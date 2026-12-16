"""Веб-приложение оценки качества данных страхового хранилища."""

import csv
from functools import wraps
from hashlib import sha256
from io import BytesIO, StringIO
import json
from math import isfinite
import os
from pathlib import Path
import re
import secrets
from uuid import uuid4

import click
from cryptography.fernet import Fernet
from flask import (
    Flask, Response, abort, current_app, flash, g, redirect, render_template, request,
    send_file, session, url_for,
)
from redis import Redis, RedisError
from sqlalchemy import event, or_, select, func
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from werkzeug.security import check_password_hash, generate_password_hash

from demo import generate
from models import Audit, CATALOG_ID_ROW, CATEGORIES, DEFAULTS, Dataset, KINDS, ROLES, Settings, User, db, now
from quality import ISSUES, SCHEMAS, assess, day, expired, read_csv
from storage import (
    MAX_FILE, archive, audit, backups, contents, import_source, load_backup, make_backup,
    metadata, restore_snapshot, retention, set_content, verified_state,
)

STAFF = ("steward", "admin")
LOGIN = re.compile(r"[A-Za-z0-9_.-]{3,32}")
SCORES = {
    "volume": "Объём", "redundancy": "Избыточность",
    "freshness": "Актуальность", "quality": "Качество",
}


def secret_file(path, create):
    try:
        with path.open("x") as output:
            path.chmod(0o600)
            output.write(create())
    except FileExistsError:
        pass
    return path.read_text().strip()


def create_app(overrides=None):
    app = Flask(__name__)
    root = Path(os.getenv("INSURANCE_HOME", app.instance_path)).resolve()
    root.mkdir(parents=True, exist_ok=True)
    app.config.update(
        SECRET_KEY=os.getenv("SECRET_KEY") or secret_file(root / "session.key", secrets.token_hex),
        SQLALCHEMY_DATABASE_URI=f"sqlite:///{root / 'catalog.sqlite'}",
        SOURCE_DIR=os.getenv("SOURCE_DIR") or root / "source",
        BACKUP_DIR=os.getenv("BACKUP_DIR") or root / "backups",
        REDIS_URL=os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0"),
        MAX_CONTENT_LENGTH=MAX_FILE + 16 * 1024,
        ASSESSMENT_DATE=None,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.getenv("SECURE_COOKIE") == "1",
    )
    app.config.update(overrides or {})
    Path(app.config["BACKUP_DIR"]).mkdir(parents=True, exist_ok=True)
    key = os.getenv("DATA_KEY") or secret_file(root / "data.key", lambda: Fernet.generate_key().decode())
    app.extensions["cipher"] = Fernet(key)
    app.extensions["history"] = Redis.from_url(
        app.config["REDIS_URL"], decode_responses=True,
        socket_connect_timeout=0.5, socket_timeout=0.5,
    )
    app.config["HISTORY_PREFIX"] = "insurance:" + sha256(
        app.config["SQLALCHEMY_DATABASE_URI"].encode()
    ).hexdigest()[:16]
    db.init_app(app)
    with app.app_context():
        event.listen(db.engine, "connect", sqlite_setup)
        db.create_all()
        if db.session.get(Settings, CATALOG_ID_ROW) is None:
            db.session.execute(
                insert(Settings).values(id=CATALOG_ID_ROW, values={"catalog_id": uuid4().hex})
                .on_conflict_do_nothing(index_elements=[Settings.id])
            )
            db.session.commit()
    register_routes(app)
    register_commands(app)
    return app


def sqlite_setup(connection, _):
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA secure_delete = ON")


def assessment_date():
    return current_app.config["ASSESSMENT_DATE"] or now().date()


def settings():
    record = db.session.get(Settings, 1)
    return record.values if record else DEFAULTS


def login_data(form):
    username = form.get("login", "").strip().lower()
    password = form.get("password", "")
    if not LOGIN.fullmatch(username) or not 10 <= len(password) <= 128:
        raise ValueError("Логин: 3–32 латинских знака. Пароль: 10–128 символов.")
    return username, password


def roles(*allowed):
    def decorate(view):
        @wraps(view)
        def checked(*args, **kwargs):
            if g.user.role not in allowed:
                abort(403)
            return view(*args, **kwargs)
        return checked
    return decorate


def visible():
    query = select(Dataset)
    if g.user.role == "owner":
        query = query.where(Dataset.owner_id == g.user.id)
    return query


def dataset(identifier):
    item = db.session.scalar(visible().where(Dataset.id == identifier))
    if not item:
        abort(404)
    return item


def report():
    return assess(list(db.session.scalars(visible())), contents, settings(), assessment_date())


def history_key(app):
    scope = str(g.user.id) if g.user.role == "owner" else "all"
    return f"{app.config['HISTORY_PREFIX']}:{scope}"


def render(page, **context):
    return render_template("page.html", page=page, **context)


def catalog_link():
    return redirect(url_for("catalog"))


def register_routes(app):
    @app.before_request
    def identify():
        g.user = db.session.get(User, session.get("uid")) if session.get("uid") else None
        if request.endpoint is None:
            return None
        if not g.user and request.endpoint not in {"login", "register", "static"}:
            return redirect(url_for("login"))
        if request.method == "POST":
            token = session.get("csrf")
            if not token or not secrets.compare_digest(token, request.form.get("csrf", "")):
                abort(400, "Форма устарела. Открой страницу заново.")
        return None

    @app.after_request
    def response_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.context_processor
    def labels():
        session.setdefault("csrf", secrets.token_hex(24))
        return dict(categories=CATEGORIES, roles=ROLES, kinds=KINDS, issue_labels=ISSUES,
                    score_labels=SCORES, today=assessment_date().isoformat(), csrf=session["csrf"])

    @app.errorhandler(ValueError)
    def invalid(error):
        db.session.rollback()
        return render("error", message=str(error)), 400

    @app.errorhandler(IntegrityError)
    def duplicate(_):
        db.session.rollback()
        return render("error", message="Логин или имя файла уже используется."), 409

    @app.errorhandler(SQLAlchemyError)
    @app.errorhandler(OSError)
    def unavailable(error):
        db.session.rollback()
        app.logger.warning("Ошибка хранилища: %s", type(error).__name__)
        return render("error", message="Хранилище сейчас недоступно. Проверь настройки и повтори."), 503

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(413)
    def http_error(error):
        messages = {
            403: "Эта операция недоступна твоей роли.",
            404: "Страница или набор данных не найдены.",
            413: "Файл слишком большой. Максимальный размер — 512 КиБ.",
        }
        return render("error", message=messages.get(error.code, error.description)), error.code

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            username, password = login_data(request.form)
            db.session.add(User(login=username, password_hash=generate_password_hash(password), role="owner"))
            audit(username, "Регистрация")
            db.session.commit()
            flash("Учётная запись создана. Теперь можно войти.")
            return redirect(url_for("login"))
        return render("auth", registering=True)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username, password = login_data(request.form)
            user = db.session.scalar(select(User).where(User.login == username))
            if not user or not check_password_hash(user.password_hash, password):
                audit(username, "Неуспешный вход")
                db.session.commit()
                raise ValueError("Неверный логин или пароль.")
            session.clear()
            session["uid"] = user.id
            audit(username, "Вход")
            db.session.commit()
            return redirect(url_for("dashboard"))
        return render("auth", registering=False)

    @app.post("/logout")
    def logout():
        audit(g.user.login, "Выход")
        db.session.commit()
        session.clear()
        return redirect(url_for("login"))

    @app.get("/")
    def dashboard():
        if g.user.role in STAFF:
            retention(settings(), assessment_date())
        stats = report()
        history_error = False
        try:
            history = app.extensions["history"].xrevrange(history_key(app), count=12)
            history = [json.loads(fields["snapshot"]) for _, fields in reversed(history)]
        except RedisError:
            history, history_error = [], True
        users = db.session.scalar(select(func.count(User.id))) if g.user.role != "owner" else None
        return render("dashboard", stats=stats, history=history, history_error=history_error,
                      users=users, cfg=settings())

    @app.post("/snapshots")
    @roles("owner", *STAFF)
    def snapshot():
        stats = report()
        if stats["index"] is None:
            raise ValueError("Импортируй данные перед сохранением замера.")
        point = {key: stats[key] for key in ("index", "total", "scores", "rows")}
        point["at"] = now().strftime("%d.%m.%Y %H:%M:%S")
        try:
            app.extensions["history"].xadd(
                history_key(app), {"snapshot": json.dumps(point)}, maxlen=100, approximate=False,
            )
        except RedisError:
            flash("Redis недоступен. Замер не сохранён, текущий расчёт доступен.")
        else:
            audit(g.user.login, "Замер показателей")
            db.session.commit()
            flash("Замер добавлен в историю.")
        return redirect(url_for("dashboard"))

    @app.get("/catalog")
    def catalog():
        filters = request.args
        query = visible()
        text = filters.get("q", "").strip()
        if text:
            query = query.where(or_(
                Dataset.name.contains(text, autoescape=True),
                Dataset.department.contains(text, autoescape=True),
                Dataset.family.contains(text, autoescape=True),
            ))
        category = filters.get("category")
        if category:
            if category not in CATEGORIES:
                raise ValueError("Неизвестная категория.")
            query = query.where(Dataset.category == category)
        format_name = filters.get("format")
        if format_name:
            if format_name != "csv":
                raise ValueError("Поддерживаемый формат — CSV.")
            query = query.where(Dataset.name.ilike("%.csv"))
        minimum = filters.get("min_bytes", "")
        if minimum:
            if not minimum.isascii() or not minimum.isdigit() or len(minimum) > 10:
                raise ValueError("Минимальный объём задаётся целым числом байт.")
            query = query.where(Dataset.stored_size >= int(minimum))
        access = filters.get("before")
        if access:
            if not day(access):
                raise ValueError("Дата последнего обращения указана неверно.")
            query = query.where(Dataset.accessed <= day(access))
        order = {"name": Dataset.name, "size": Dataset.stored_size.desc(), "accessed": Dataset.accessed,
                 "created": Dataset.created.desc()}
        items = list(db.session.scalars(query.order_by(order.get(filters.get("sort"), Dataset.name))))
        return render("catalog", items=items, filters=filters)

    @app.post("/source/import")
    @roles(*STAFF)
    def scan_source():
        inserted, errors = import_source(g.user, assessment_date())
        retention(settings(), assessment_date())
        flash(f"Новых файлов в каталоге: {inserted}.")
        for message in errors:
            flash(message)
        return catalog_link()

    @app.get("/datasets/<identifier>")
    def view_dataset(identifier):
        item = dataset(identifier)
        stats = report()
        return render("dataset", item=item, issues=stats["detail"].get(item.id),
                      can_delete=expired(item, settings(), assessment_date()),
                      duplicates=item.id in stats["duplicate_ids"])

    @app.route("/datasets/new", methods=["GET", "POST"])
    @app.route("/datasets/<identifier>/edit", methods=["GET", "POST"])
    @roles("owner", *STAFF)
    def edit_dataset(identifier=None):
        item = dataset(identifier) if identifier else None
        if request.method == "GET":
            return render("edit", item=item, schemas=SCHEMAS)
        info = metadata(request.form, assessment_date())
        if item is None:
            item = Dataset(id=uuid4().hex, owner_id=g.user.id, source="Загрузка", **info)
        upload = request.files.get("csv")
        if upload and upload.filename:
            data = upload.stream.read(MAX_FILE + 1)
        elif identifier:
            data = contents(item)
        else:
            raise ValueError("Выбери CSV-файл.")
        for field, value in info.items():
            setattr(item, field, value)
        if not identifier or upload and upload.filename:
            set_content(item, data)
        else:
            read_csv(data, item.category)
        db.session.add(item)
        audit(g.user.login, "Изменение метаданных или файла" if identifier else "Добавление", item.name)
        db.session.commit()
        retention(settings(), assessment_date())
        flash("Набор сохранён.")
        return redirect(url_for("view_dataset", identifier=item.id))

    @app.post("/datasets/<identifier>/download")
    @roles("owner", *STAFF)
    def download(identifier):
        item = dataset(identifier)
        data = contents(item)
        item.accessed = assessment_date()
        audit(g.user.login, "Чтение файла", item.name)
        db.session.commit()
        return send_file(BytesIO(data), mimetype="text/csv", as_attachment=True, download_name=item.name)

    @app.post("/datasets/<identifier>/request")
    @roles("owner", *STAFF)
    def lifecycle_request(identifier):
        item = dataset(identifier)
        action = request.form.get("action")
        if action not in {"archive", "delete"}:
            raise ValueError("Выбери архивирование или удаление.")
        if action == "archive" and item.archived:
            raise ValueError("Этот набор уже в архиве.")
        item.pending = action
        audit(g.user.login, "Запрос на архивирование" if action == "archive" else "Запрос на удаление", item.name)
        db.session.commit()
        flash("Запрос зарегистрирован.")
        return redirect(url_for("view_dataset", identifier=item.id))

    @app.post("/datasets/<identifier>/archive")
    @roles(*STAFF)
    def archive_dataset(identifier):
        item = dataset(identifier)
        if item.pending != "archive":
            raise ValueError("Для ручного архивирования нужен запрос.")
        archive(item, assessment_date(), g.user.login)
        db.session.commit()
        flash("Набор переведён в сжатый архив.")
        return redirect(url_for("view_dataset", identifier=item.id))

    @app.post("/datasets/<identifier>/delete")
    @roles("admin")
    def delete_dataset(identifier):
        item = dataset(identifier)
        if request.form.get("confirm") != "yes":
            raise ValueError("Отметь подтверждение удаления.")
        if item.pending != "delete" or not item.archived or not expired(item, settings(), assessment_date()):
            raise ValueError("Удаление доступно после запроса, архивирования и истечения срока.")
        audit(g.user.login, "Подтверждённое удаление", item.name)
        db.session.delete(item)
        db.session.commit()
        flash("Управляемая копия удалена.")
        return catalog_link()

    @app.post("/datasets/<identifier>/duplicate")
    @roles(*STAFF)
    def confirm_duplicate(identifier):
        item = dataset(identifier)
        if item.id not in report()["duplicate_ids"]:
            raise ValueError("У набора нет подтверждаемого совпадения SHA-256.")
        item.confirmed = True
        audit(g.user.login, "Подтверждение дубликата", item.name)
        db.session.commit()
        flash("Дубликат подтверждён.")
        return redirect(url_for("view_dataset", identifier=item.id))

    @app.route("/settings", methods=["GET", "POST"])
    @roles(*STAFF)
    def rules():
        if request.method == "POST":
            try:
                values = {
                    "inactive": int(request.form["inactive"]),
                    "budget_kib": int(request.form["budget_kib"]),
                    "energy": float(request.form["energy"]),
                    "tariff": float(request.form["tariff"]),
                    "retention": {key: int(request.form[key]) for key in CATEGORIES},
                }
                days = [values["inactive"], *values["retention"].values()]
                if not all(1 <= value <= 36_500 for value in days):
                    raise ValueError
                if not 1 <= values["budget_kib"] <= 1_000_000_000:
                    raise ValueError
                if not all(isfinite(values[k]) and 0 <= values[k] <= 1_000_000 for k in ("tariff", "energy")):
                    raise ValueError
            except (KeyError, ValueError):
                raise ValueError("Проверь сроки, лимит объёма и удельные показатели.") from None
            db.session.merge(Settings(id=1, values=values))
            audit(g.user.login, "Изменение настроек")
            db.session.commit()
            changed = retention(values, assessment_date())
            flash(f"Настройки сохранены. Автоматически архивировано: {changed}.")
            return redirect(url_for("rules"))
        return render("settings", cfg=settings())

    @app.route("/backups", methods=["GET", "POST"])
    @roles("admin")
    def backup_page():
        if request.method == "POST":
            action = request.form.get("action")
            if action in {"full", "incremental"}:
                name = make_backup(action, settings())
                audit(g.user.login, "Создание резервной копии", f"{action} {name}")
                flash("Резервная копия создана.")
            elif action in {"verify", "restore"}:
                name = request.form.get("name", "")
                if action == "restore" and request.form.get("confirm") != "yes":
                    raise ValueError("Подтверди замену каталога данными из копии.")
                items, saved_settings = verified_state(name)
                if action == "restore":
                    restore_snapshot(items, saved_settings)
                    if saved_settings is None:
                        flash("В старой копии нет настроек. Сохранены текущие правила хранения.")
                audit(g.user.login, "Восстановление" if action == "restore" else "Проверка копии", name)
                verb = "Восстановлено" if action == "restore" else "Проверено"
                flash(f"{verb} наборов: {len(items)}. Контрольные суммы совпали.")
            else:
                raise ValueError("Выбери операцию с резервной копией.")
            db.session.commit()
            return redirect(url_for("backup_page"))
        entries = []
        for path in backups():
            try:
                record = load_backup(path.stem)
                entries.append((path.stem, record["kind"], record["at"], len(record["rows"]), len(record["deleted"])))
            except ValueError:
                entries.append((path.stem, "damaged", "—", "—", "—"))
        return render("backups", entries=entries)

    @app.route("/users", methods=["GET", "POST"])
    @roles("admin")
    def users_page():
        if request.method == "POST":
            target = db.session.get(User, request.form.get("id", type=int))
            role = request.form.get("role")
            if not target or target.id == g.user.id or role not in ROLES:
                raise ValueError("Выбери другого пользователя и действительную роль.")
            old = target.role
            target.role = role
            audit(g.user.login, "Изменение роли", f"{target.login}: {old} → {role}")
            db.session.commit()
            flash("Роль обновлена.")
            return redirect(url_for("users_page"))
        return render("users", users=db.session.scalars(select(User).order_by(User.login)).all())

    @app.get("/audit")
    @roles("admin", "auditor")
    def audit_page():
        return render("audit", events=db.session.scalars(select(Audit).order_by(Audit.id.desc())).all())

    @app.get("/report.csv")
    @roles("admin", "auditor")
    def export_report():
        stats = report()
        output = StringIO()
        writer = csv.writer(output)
        writer.writerow(("Показатель", "Значение"))
        keys = ("index", "count", "total", "active", "rows", "failed", "saving", "duplicate_share",
                "backup_share", "derived_share", "stale_share", "overdue_share", "compression",
                "age_mean", "age_max", "duplicate_count", "versions", "waste", "quality_gain")
        writer.writerows((key, stats[key]) for key in keys)
        writer.writerows(stats["scores"].items())
        writer.writerows(stats["quality"].items())
        for field, factor in (("cost_rub_month", settings()["tariff"]),
                              ("energy_kwh_month", settings()["energy"])):
            for scope in ("total", "waste", "saving"):
                writer.writerow((f"{field}_{scope}", stats[scope] / 1024**3 * factor))
        audit(g.user.login, "Выгрузка отчёта")
        db.session.commit()
        return Response("\ufeff" + output.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=report.csv"})

    @app.get("/about")
    def about():
        return render("about", contact=os.getenv("AUTHOR_CONTACT") or "https://github.com/Snikeee")


def register_commands(app):
    @app.cli.command("init-admin")
    @click.argument("login")
    @click.password_option(confirmation_prompt=True)
    def init_admin(login, password):
        username, password = login_data({"login": login, "password": password})
        if db.session.scalar(select(User).where(User.login == username)):
            raise click.ClickException("Этот логин уже используется.")
        db.session.add(User(login=username, password_hash=generate_password_hash(password), role="admin"))
        audit(username, "Создание администратора")
        db.session.commit()
        click.echo(f"Создан администратор {username}.")

    @app.cli.command("demo")
    @click.option("--clean", is_flag=True, help="Создать исправленные исходные файлы.")
    @click.option("--date", "date_text", help="Дата измерения ГГГГ-ММ-ДД.")
    def demo(clean, date_text):
        today = day(date_text) if date_text else assessment_date()
        if not today:
            raise click.ClickException("Укажи дату в формате ГГГГ-ММ-ДД.")
        root = Path(app.config["SOURCE_DIR"])
        if any(root.iterdir()) if root.is_dir() else root.exists():
            raise click.ClickException("Для генерации нужен пустой SOURCE_DIR.")
        generate(root, today, clean=clean)
        click.echo(f"Учебный источник: {root}")

    @app.cli.command("retention")
    def retention_command():
        click.echo(f"Архивировано: {retention(settings(), assessment_date())}")
