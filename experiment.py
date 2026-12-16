"""Воспроизводимый прогон сценария на отдельных учебных данных."""

from argparse import ArgumentParser
from datetime import date
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from sqlalchemy import select
from werkzeug.security import generate_password_hash

from app import assessment_date, create_app, settings
from demo import generate
from models import DEFAULTS, Dataset, User, db, now
from quality import assess, inspect_rows, read_csv
from storage import contents, verified_state

PASSWORD = "insurance-demo-password"


def measure():
    result = assess(list(db.session.scalars(select(Dataset))), contents, settings(), assessment_date())
    result["breakdown"] = {key: dict(values) for key, values in result["breakdown"].items()}
    result["recommendations"] = [(item.name, measure, saving) for item, measure, saving in result["plan"]]
    result["archive"] = db.session.query(Dataset).filter(Dataset.archived.is_not(None)).count()
    for key in ("duplicate_ids", "detail", "plan"):
        del result[key]
    return result


def run(root, model_date=None):
    root = Path(root)
    model_date = model_date or now().date()
    config = {
        "TESTING": True, "SECRET_KEY": "coursework-test-session",
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{root / 'test.sqlite'}",
        "SOURCE_DIR": root / "source", "BACKUP_DIR": root / "backups",
        "ASSESSMENT_DATE": model_date,
    }
    app = create_app(config)
    generate(root / "source", model_date)
    generate(root / "clean", model_date, clean=True)
    with app.test_client() as client:
        def post(route, data=None, expected=302):
            with client.session_transaction() as session:
                token = session.get("csrf")
            response = client.post(route, data={**(data or {}), "csrf": token or ""})
            assert response.status_code == expected, (route, response.status_code, response.text[:1000])
            return response

        def login(username):
            client.get("/login")
            post("/login", {"login": username, "password": PASSWORD})
            assert client.get("/").status_code == 200

        def switch(username):
            post("/logout")
            login(username)

        def find(name):
            with app.app_context():
                return db.session.scalar(select(Dataset).where(Dataset.name == name))

        def current():
            with app.app_context():
                return measure()

        def backup(action, **data):
            return post("/backups", {"action": action, **data})

        def newest():
            return sorted((root / "backups").glob("*.json"))[-1]

        assert client.get("/catalog").location.endswith("/login")
        assert client.post("/register", data={"login": "owner", "password": PASSWORD}).status_code == 400
        result = app.test_cli_runner().invoke(args=["init-admin", "admin", "--password", PASSWORD])
        assert result.exit_code == 0, result.output
        for username in ("owner", "steward", "auditor"):
            assert client.get("/register").status_code == 200
            post("/register", {"login": username, "password": PASSWORD})
        login("admin")
        with app.app_context():
            user_ids = dict(db.session.execute(select(User.login, User.id)).all())
        for role in ("steward", "auditor"):
            post("/users", {"id": user_ids[role], "role": role})

        switch("owner")
        post("/source/import", expected=403)
        assert "Импортировать каталог" not in client.get("/catalog").text
        switch("admin")
        post("/users", {"id": user_ids["owner"], "role": "steward"})
        switch("owner")
        post("/source/import")
        switch("admin")
        post("/users", {"id": user_ids["owner"], "role": "owner"})
        switch("owner")
        post("/source/import", expected=403)
        assert b"policies_v2.csv" in client.get("/catalog?category=policies&format=csv&min_bytes=100").data
        assert b"claims_v2.csv" not in client.get("/catalog?category=policies").data
        assert client.get("/audit").status_code == 403
        assert client.get("/settings").status_code == 403
        assert client.get("/catalog?min_bytes=wrong").status_code == 400
        assert client.get("/about").status_code == 200
        assert client.get("/datasets/new").status_code == 200
        first_day = model_date.isoformat()
        fields = {
            "name": "owner_check.csv", "category": "policies", "department": "Учебный",
            "family": "manual-check", "version": 1, "kind": "original",
            "created": first_day, "modified": first_day, "accessed": first_day,
        }
        post("/datasets/new", {**fields, "csv": (BytesIO(b"bad"), "bad.csv")}, 400)
        primary = find("policies_v2.csv")
        duplicate = find("policies_v2_copy.csv")
        assert primary.checksum == duplicate.checksum and primary.checksum.encode() in client.get(
            f"/datasets/{primary.id}"
        ).data
        assert b"P021" not in primary.content
        with app.app_context():
            pair = assess([primary, duplicate], contents, settings(), model_date)
            assert pair["versions"] == 0 and pair["duplicate_count"] == 1
            row = read_csv(contents(primary), "policies")[0]
            reference = {"policies": {row["policy_id"]: {tuple(row.values())}}}
            repeats = inspect_rows("policies", [row, row], reference, model_date)
            assert repeats == [(3, row["policy_id"], [("conflict", "Повтор строки 2")])]
        post(f"/datasets/{duplicate.id}/request", {"action": "archive"})
        post(f"/datasets/{duplicate.id}/delete", {"confirm": "yes"}, 403)
        switch("steward")
        post(f"/datasets/{duplicate.id}/duplicate")
        assert find(duplicate.name).confirmed
        assert client.get("/users").status_code == 403
        switch("auditor")
        assert client.get("/audit").status_code == 200
        assert client.get("/report.csv").status_code == 200
        assert client.get(f"/datasets/{primary.id}/edit").status_code == 403
        post("/snapshots", expected=403)

        switch("admin")
        before = current()
        assert before["count"] == 7 and before["archive"] == 2 and before["rows"] == 501
        assert before["failed"] == 15 and before["duplicate_count"] == 1
        assert "claims_v1_backup.csv" not in client.get("/catalog?min_bytes=1000").text
        post("/snapshots")
        backup("full")
        full = newest().stem
        backup("verify", name=full)
        post(f"/datasets/{duplicate.id}/archive")
        post("/settings", {
            "inactive": 180, "budget_kib": 30, "tariff": DEFAULTS["tariff"], "energy": DEFAULTS["energy"],
            "policies": 180, "claims": 365, "payments": 365,
        })
        for name in ("policies_v2_copy.csv", "policies_v1.csv", "claims_v1_backup.csv", "payments_v1_copy.csv"):
            item = find(name)
            assert item.archived
            post(f"/datasets/{item.id}/request", {"action": "delete"})
            post(f"/datasets/{item.id}/delete", expected=400)
            post(f"/datasets/{item.id}/delete", {"confirm": "yes"})
            assert find(name) is None

        for name in ("policies_v2.csv", "claims_v2.csv", "payments_v2.csv"):
            item = find(name)
            data = {key: getattr(item, key) for key in ("name", "department", "family", "category", "version", "kind")}
            data.update({key: getattr(item, key).isoformat() for key in ("created", "modified", "accessed")})
            data["csv"] = (BytesIO((root / "clean" / name).read_bytes()), name)
            post(f"/datasets/{item.id}/edit", data)
        after = current()
        assert after["count"] == 3 and after["rows"] == 500
        assert after["failed"] == 0 and after["index"] == 100.0
        assert after["index"] > before["index"] and after["total"] < before["total"]
        post("/snapshots")
        assert client.get("/").text.count('aria-label="Индекс ') == 2
        backup("incremental")
        incremental_path = newest()
        incremental = incremental_path.stem
        backup("verify", name=incremental)
        post(f"/datasets/{primary.id}/request", {"action": "archive"})
        post(f"/datasets/{primary.id}/archive")
        archive_check = current()
        assert archive_check["archive"] == 1 and archive_check["rows"] == 260
        assert archive_check["failed"] == 0

        encrypted = incremental_path.read_bytes()
        header = json.loads(encrypted)
        header["sha256"] = "0" * 64
        incremental_path.write_text(json.dumps(header))
        post("/backups", {"action": "verify", "name": incremental}, 400)
        post("/backups", {"action": "restore", "name": incremental, "confirm": "yes"}, 400)
        assert current() == archive_check
        incremental_path.write_bytes(encrypted)

        backup("restore", name=full, confirm="yes")
        assert client.get("/").status_code == 200
        assert current() == before
        assert find("policies_v2.csv").checksum == primary.checksum
        backup("restore", name=incremental, confirm="yes")
        assert client.get("/").status_code == 200
        assert current() == after
        with app.app_context():
            assert settings()["retention"]["policies"] == 180
        assert "Восстановление" in client.get("/audit").text
        assert client.get("/backups").status_code == 200
        assert client.get("/missing").status_code == 404
        switch("owner")
        clean_csv = (root / "clean" / "policies_v2.csv").read_bytes()
        post("/datasets/new", {**fields, "csv": (BytesIO(clean_csv), "owner_check.csv")})
        added = find("owner_check.csv")
        response = post(f"/datasets/{added.id}/download", expected=200)
        assert response.data == clean_csv and response.headers["Content-Disposition"].startswith("attachment")

    other_db = create_app({
        **config, "SQLALCHEMY_DATABASE_URI": f"sqlite:///{root / 'other.sqlite'}",
    })
    with other_db.app_context():
        db.session.add(User(id=user_ids["owner"], login="another_owner", role="owner",
                            password_hash=generate_password_hash(PASSWORD)))
        db.session.commit()
        try:
            verified_state(full)
        except ValueError as error:
            assert "другого каталога" in str(error), error
        else:
            raise AssertionError("Копия из другого каталога прошла проверку.")
        assert db.session.scalar(select(Dataset.id).limit(1)) is None

    with app.app_context():
        if not Path(root / "keep").exists():
            app.extensions["history"].delete(f"{app.config['HISTORY_PREFIX']}:all")
    return {"date": model_date.isoformat(), "before": before, "after": after}


if __name__ == "__main__":
    parser = ArgumentParser(description="Запустить контрольный эксперимент.")
    parser.add_argument("--date", type=date.fromisoformat, help="Дата замера в формате ГГГГ-ММ-ДД.")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="insurance-experiment-") as temporary:
        print(json.dumps(run(temporary, args.date), ensure_ascii=False, indent=2))
