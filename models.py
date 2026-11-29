"""Таблицы приложения и значения настроек по умолчанию."""

from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()
CATALOG_ID_ROW = 2

CATEGORIES = {"policies": "Полисы", "claims": "Страховые случаи", "payments": "Выплаты"}
KINDS = {"original": "Основной", "copy": "Производная копия", "backup": "Резервная копия"}
ROLES = {
    "owner": "Владелец данных", "steward": "Дата-стюард",
    "admin": "Администратор", "auditor": "Аудитор",
}
DEFAULTS = {
    "inactive": 180, "budget_kib": 30, "tariff": 24.0, "energy": 0.12,
    "retention": {"policies": 730, "claims": 365, "payments": 365},
}


def now():
    return datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    login = db.Column(db.String(32), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(12), nullable=False, default="owner")


class Dataset(db.Model):
    id = db.Column(db.String(32), primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    owner_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    owner = db.relationship(User)
    category = db.Column(db.String(12), nullable=False)
    department = db.Column(db.String(60), nullable=False)
    family = db.Column(db.String(80), nullable=False)
    version = db.Column(db.Integer, nullable=False)
    kind = db.Column(db.String(12), nullable=False)
    source = db.Column(db.String(100), nullable=False)
    created = db.Column(db.Date, nullable=False)
    modified = db.Column(db.Date, nullable=False)
    accessed = db.Column(db.Date, nullable=False)
    size = db.Column(db.Integer, nullable=False)
    packed_size = db.Column(db.Integer, nullable=False)
    checksum = db.Column(db.String(64), nullable=False)
    content = db.Column(db.LargeBinary, nullable=False)
    archived = db.Column(db.Date)
    pending = db.Column(db.String(10))
    confirmed = db.Column(db.Boolean, nullable=False, default=False)
    __table_args__ = (db.UniqueConstraint("owner_id", "name"),)

    @property
    def stored_size(self):
        return min(self.packed_size, self.size) if self.archived else self.size


class Settings(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    values = db.Column(db.JSON, nullable=False)


class Audit(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    at = db.Column(db.DateTime, nullable=False, default=now)
    actor = db.Column(db.String(40), nullable=False)
    event = db.Column(db.String(60), nullable=False)
    detail = db.Column(db.String(240), nullable=False)
