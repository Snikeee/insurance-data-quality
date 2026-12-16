"""Инвентаризация каталогов, архивирование и резервные копии."""

import base64
from datetime import date, datetime, timezone
import gzip
from hashlib import sha256
import json
from pathlib import Path
import re
from uuid import uuid4

from cryptography.fernet import InvalidToken
from flask import current_app
from sqlalchemy import delete, select

from models import Audit, CATALOG_ID_ROW, CATEGORIES, Dataset, KINDS, Settings, User, db, now
from quality import day, expired, read_csv

MAX_FILE = 512 * 1024
SAFE_NAME = re.compile(r"[\w .-]+\.csv", re.IGNORECASE)
ID = re.compile(r"[a-f0-9]{32}")
DATE_FIELDS = ("created", "modified", "accessed", "archived")
COLUMNS = tuple(column.name for column in Dataset.__table__.columns)
DEPARTMENTS = ("Андеррайтинг", "Урегулирование", "Финансы")


def audit(actor, event, detail=""):
    db.session.add(Audit(actor=actor, event=event, detail=detail[:240]))


def cipher():
    return current_app.extensions["cipher"]


def contents(item):
    try:
        data = cipher().decrypt(item.content)
        return gzip.decompress(data) if item.archived and item.packed_size < item.size else data
    except (InvalidToken, OSError, EOFError) as error:
        raise ValueError("Файл повреждён или не открывается текущим ключом.") from error


def compressed(data):
    return gzip.compress(data, mtime=0)


def metadata(fields, today):
    info = {key: str(fields.get(key, "")).strip() for key in (
        "name", "category", "department", "family", "kind",
    )}
    name = info["name"]
    if len(name) > 120 or not SAFE_NAME.fullmatch(name) or name.startswith("."):
        raise ValueError("Имя должно оканчиваться на .csv и не содержать пути.")
    if info["category"] not in CATEGORIES or info["kind"] not in KINDS:
        raise ValueError("Выбери категорию и вид файла.")
    if not 1 <= len(info["department"]) <= 60 or not 1 <= len(info["family"]) <= 80:
        raise ValueError("Укажи подразделение и имя набора (до 60 и 80 знаков).")
    version = str(fields.get("version", ""))
    if not version.isascii() or not version.isdigit() or len(version) > 5 or not int(version):
        raise ValueError("Версия должна быть целым числом от 1 до 99999.")
    info["version"] = int(version)
    for key in DATE_FIELDS[:3]:
        info[key] = day(fields.get(key))
    if not all(info[key] for key in DATE_FIELDS[:3]):
        raise ValueError("Укажи три даты в формате ГГГГ-ММ-ДД.")
    if not (info["created"] <= info["modified"] <= today and
            info["created"] <= info["accessed"] <= today):
        raise ValueError("Даты изменения и обращения должны быть между созданием и текущей датой.")
    return info


def set_content(item, data):
    if not data or len(data) > MAX_FILE:
        raise ValueError("Размер файла должен быть от 1 байта до 512 КиБ.")
    read_csv(data, item.category)
    packed = compressed(data)
    item.size, item.packed_size = len(data), len(packed)
    item.checksum = sha256(data).hexdigest()
    item.content = cipher().encrypt(packed if item.archived and len(packed) < len(data) else data)
    item.confirmed = False


def archive(item, today, actor):
    if not item.archived:
        if item.packed_size < item.size:
            item.content = cipher().encrypt(compressed(contents(item)))
        item.archived = today
        if item.pending == "archive":
            item.pending = None
        audit(actor, "Архивирование", item.name)


def retention(config, today):
    items = db.session.scalars(select(Dataset).where(Dataset.archived.is_(None)))
    archived = 0
    for item in items:
        if expired(item, config, today):
            archive(item, today, "система")
            archived += 1
    if archived:
        db.session.commit()
    return archived


def source_metadata(path, stamp):
    def iso(timestamp):
        return datetime.fromtimestamp(timestamp, timezone.utc).date().isoformat()

    parts = re.fullmatch(r"(policies|claims|payments)(?:_v(\d+))?(?:_(copy|backup))?", path.stem)
    if not parts:
        raise ValueError("Имя источника должно соответствовать шаблону категории и версии.")
    category, version, kind = parts.groups()
    return {
        "name": path.name, "category": category, "version": version or "1",
        "kind": kind or "original", "family": category,
        "department": DEPARTMENTS[list(CATEGORIES).index(category)],
        "created": iso(getattr(stamp, "st_birthtime", stamp.st_mtime)),
        "modified": iso(stamp.st_mtime), "accessed": iso(stamp.st_atime),
    }


def import_source(owner, today):
    root = Path(current_app.config["SOURCE_DIR"])
    if not root.is_dir():
        raise ValueError("Каталог источника недоступен. Проверь настройку SOURCE_DIR.")
    manifest_path = root / "inventory.json"
    manifest = {}
    if manifest_path.is_file() and not manifest_path.is_symlink():
        try:
            with manifest_path.open("rb") as handle:
                manifest = json.loads(handle.read(MAX_FILE + 1))
            if not isinstance(manifest, dict):
                raise ValueError
        except (ValueError, OSError) as error:
            raise ValueError("Файл inventory.json повреждён или недоступен.") from error
    existing = set(db.session.scalars(select(Dataset.name).where(Dataset.owner_id == owner.id)))
    files = sorted(root.glob("*.csv"))
    if len(files) > 100:
        raise ValueError("За один импорт допускается до 100 CSV-файлов.")
    inserted, errors = 0, []
    for path in files:
        if path.is_symlink() or not path.is_file() or path.name in existing:
            continue
        try:
            info = source_metadata(path, path.stat())
            overrides = manifest.get(path.name, {})
            if not isinstance(overrides, dict):
                raise ValueError("Метаданные файла должны быть объектом JSON.")
            info.update({key: value for key, value in overrides.items() if key in info and key != "name"})
            item = Dataset(id=uuid4().hex, owner_id=owner.id, source="Каталог", **metadata(info, today))
            with path.open("rb") as handle:
                set_content(item, handle.read(MAX_FILE + 1))
            db.session.add(item)
            audit(owner.login, "Инвентаризация", item.name)
            inserted += 1
        except (ValueError, OSError) as error:
            errors.append(f"{path.name} — {error}")
    db.session.commit()
    return inserted, errors


def data_snapshot():
    state = {}
    for item, login in db.session.execute(select(Dataset, User.login).join(Dataset.owner)):
        row = {key: getattr(item, key) for key in COLUMNS}
        row["owner_login"] = login
        for key in DATE_FIELDS:
            row[key] = row[key].isoformat() if row[key] else None
        row["content"] = base64.b64encode(row["content"]).decode("ascii")
        state[item.id] = row
    return state


def backup_dir():
    return Path(current_app.config["BACKUP_DIR"])


def backups():
    return sorted(backup_dir().glob("*.json"), key=lambda path: path.name, reverse=True)


def load_backup(name):
    if not re.fullmatch(r"\d{20}-[a-f0-9]{32}", name):
        raise ValueError("Недопустимый номер резервной копии.")
    try:
        header = json.loads((backup_dir() / f"{name}.json").read_text())
        blob = base64.b64decode(header["content"], validate=True)
        if sha256(blob).hexdigest() != header["sha256"]:
            raise ValueError
        record = json.loads(cipher().decrypt(blob))
        if record["name"] != name or record["kind"] not in {"full", "incremental"}:
            raise ValueError
        if record["parent"] and record["parent"] >= name:
            raise ValueError
        return record
    except (OSError, ValueError, KeyError, TypeError, InvalidToken) as error:
        raise ValueError(f"Копия {name} отсутствует или не прошла проверку целостности.") from error


def catalog_id():
    return db.session.get(Settings, CATALOG_ID_ROW).values["catalog_id"]


def resolve_backup(name):
    chain = []
    identity = catalog_id()
    while name:
        record = load_backup(name)
        if not record.get("catalog_id"):
            raise ValueError("Старая копия без привязки к каталогу. Создай новую полную копию.")
        if record["catalog_id"] != identity:
            raise ValueError("Резервная копия создана для другого каталога.")
        chain.append(record)
        name = record["parent"]
    if not chain or chain[-1]["kind"] != "full":
        raise ValueError("Для цепочки требуется полная копия.")
    state = {}
    for record in reversed(chain):
        for key in record["deleted"]:
            state.pop(key, None)
        state.update(record["rows"])
    return state, chain[0].get("settings")


def make_backup(kind, settings):
    if kind not in {"full", "incremental"}:
        raise ValueError("Неизвестный вид резервной копии.")
    paths = backups()
    if kind == "incremental" and not paths:
        raise ValueError("Сначала создай полную копию.")
    parent = paths[0].stem if kind == "incremental" else None
    previous = resolve_backup(parent)[0] if parent else {}
    state = data_snapshot()
    name = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S%f") + "-" + uuid4().hex
    record = {
        "name": name, "parent": parent, "kind": kind, "at": now().isoformat(" "),
        "catalog_id": catalog_id(), "settings": settings,
        "rows": {key: value for key, value in state.items() if previous.get(key) != value},
        "deleted": sorted(previous.keys() - state.keys()),
    }
    blob = cipher().encrypt(json.dumps(record, ensure_ascii=False).encode("utf-8"))
    header = {"sha256": sha256(blob).hexdigest(), "content": base64.b64encode(blob).decode("ascii")}
    target = backup_dir() / f"{name}.json"
    temporary = target.with_suffix(".tmp")
    try:
        with temporary.open("x", encoding="utf-8") as handle:
            json.dump(header, handle)
        temporary.replace(target)
    finally:
        temporary.unlink(missing_ok=True)
    return name


def verified_state(name):
    users = dict(db.session.execute(select(User.id, User.login)).all())
    result = []
    state, saved_settings = resolve_backup(name)
    for key, row in state.items():
        if not ID.fullmatch(key) or row["id"] != key:
            raise ValueError("Копия ссылается на неизвестный объект.")
        owner_login = users.get(row["owner_id"])
        if not owner_login or owner_login != row.get("owner_login"):
            raise ValueError("Владелец набора в резервной копии не совпадает с учётной записью.")
        values = {key: row[key] for key in COLUMNS}
        for field in DATE_FIELDS:
            values[field] = date.fromisoformat(row[field]) if row[field] else None
        values["content"] = base64.b64decode(row["content"], validate=True)
        item = Dataset(**values)
        data = contents(item)
        if sha256(data).hexdigest() != item.checksum or len(data) != item.size:
            raise ValueError(f"Не совпадает контрольная сумма набора {item.name}.")
        read_csv(data, item.category)
        result.append(item)
    return result, saved_settings


def restore_snapshot(items, saved_settings):
    if saved_settings is not None:
        db.session.merge(Settings(id=1, values=saved_settings))
    db.session.execute(delete(Dataset))
    db.session.add_all(items)
