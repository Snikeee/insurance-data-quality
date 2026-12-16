"""Правила проверки страховых выгрузок и расчёт показателей."""

from collections import Counter, defaultdict
import csv
from datetime import date
from decimal import Decimal, InvalidOperation
from io import StringIO

SCHEMAS = {
    "policies": ("policy_id", "start", "end", "premium", "status"),
    "claims": ("claim_id", "policy_id", "event_date", "amount", "status"),
    "payments": ("payment_id", "claim_id", "paid_at", "amount", "status"),
}
STATUSES = {
    "policies": {"active", "closed"},
    "claims": {"open", "approved", "rejected"},
    "payments": {"paid", "pending"},
}
LIMITS = {"policies": 250_000, "claims": 500_000, "payments": 500_000}
ISSUES = {
    "missing": "Пропуск", "invalid": "Нарушение правила",
    "conflict": "Противоречие", "anomaly": "Аномалия",
}
WEIGHTS = {"volume": .15, "redundancy": .20, "freshness": .20, "quality": .45}


def read_csv(data, category):
    try:
        reader = csv.DictReader(StringIO(data.decode("utf-8-sig"), newline=""), strict=True)
        fields = SCHEMAS[category]
        if not reader.fieldnames or set(reader.fieldnames) != set(fields):
            raise ValueError("Ожидаются столбцы " + ", ".join(fields))
        if len(reader.fieldnames) != len(fields):
            raise ValueError("Заголовки CSV должны быть уникальны.")
        rows = []
        for row in reader:
            if None in row or None in row.values():
                raise ValueError("Количество полей в строке не совпадает с заголовком.")
            rows.append({field: row[field].strip() for field in fields})
        return rows
    except (UnicodeError, csv.Error) as error:
        raise ValueError("Нужен корректный CSV в UTF-8 с разделителем «запятая».") from error


def day(value):
    try:
        result = date.fromisoformat(value)
        return result if result.isoformat() == value else None
    except (ValueError, TypeError):
        return None


def money(value):
    try:
        amount = Decimal(value)
        return amount if amount.is_finite() and amount > 0 else None
    except InvalidOperation:
        return None


def group(item):
    return item.owner_id, item.category, item.department, item.family


def priority(item):
    return item.kind != "original", -item.version, -item.modified.toordinal(), item.name, item.id


def expired(item, config, today):
    return (today - item.created).days >= config["retention"][item.category]


def inspect_rows(category, rows, reference, today):
    key = SCHEMAS[category][0]
    issues = []
    seen = {}
    for number, row in enumerate(rows, 2):
        found = []
        values = tuple(row[field] for field in SCHEMAS[category])
        if values in seen:
            found.append(("conflict", f"Повтор строки {seen[values]}"))
        else:
            seen[values] = number
        missing = [field for field, value in row.items() if not value]
        if missing:
            found.append(("missing", "Пустые поля " + ", ".join(missing)))
        parsed = {}
        for field in SCHEMAS[category]:
            if field in {"start", "end", "event_date", "paid_at"} and row[field]:
                parsed[field] = day(row[field])
                if not parsed[field]:
                    found.append(("invalid", f"Неверная дата в поле {field}"))
        value = row.get("premium", row.get("amount"))
        amount = money(value) if value else None
        if value and amount is None:
            found.append(("invalid", "Сумма должна быть положительным числом"))
        if row["status"] and row["status"] not in STATUSES[category]:
            found.append(("invalid", "Неизвестный статус"))
        if amount and amount > LIMITS[category]:
            found.append(("anomaly", "Сумма выше учебного порога"))
        if row[key] and len(reference[category][row[key]]) > 1:
            found.append(("conflict", f"Разные значения для ключа {row[key]}"))
        if category == "policies":
            start, end = parsed.get("start"), parsed.get("end")
            if start and end and start > end:
                found.append(("conflict", "Окончание полиса раньше начала"))
        else:
            verify_link(category, row, parsed, amount, reference, today, found)
        if found:
            issues.append((number, row[key], found))
    return issues


def verify_link(category, row, parsed, amount, reference, today, found):
    target, key = ("policies", "policy_id") if category == "claims" else ("claims", "claim_id")
    linked = reference[target].get(row[key], set())
    if row[key] and not linked:
        found.append(("conflict", f"Связанный объект {row[key]} отсутствует"))
    date_field = "event_date" if category == "claims" else "paid_at"
    moment = parsed.get(date_field)
    if moment and moment > today:
        found.append(("invalid", "Дата операции находится в будущем"))
    if len(linked) != 1:
        return
    parent = dict(zip(SCHEMAS[target], next(iter(linked))))
    if category == "claims":
        start, end = day(parent["start"]), day(parent["end"])
        if moment and start and end and not start <= moment <= end:
            found.append(("conflict", "Событие находится вне срока действия полиса"))
    else:
        event, claim_sum = day(parent["event_date"]), money(parent["amount"])
        if moment and event and moment < event:
            found.append(("conflict", "Выплата проведена раньше события"))
        if amount and claim_sum and amount > claim_sum:
            found.append(("conflict", "Выплата больше заявленной суммы"))
        if row["status"] == "paid" and parent["status"] in {"open", "rejected"}:
            found.append(("conflict", "Выплата без одобренного случая"))


def build_quality(current, archived, read, today):
    references = defaultdict(lambda: {category: defaultdict(set) for category in SCHEMAS})
    archive_refs = defaultdict(set)
    parsed = {}
    for item in (*current, *archived):
        rows = read_csv(read(item), item.category)
        if not item.archived:
            parsed[item.id] = rows
        key = SCHEMAS[item.category][0]
        for row in rows:
            if not row[key]:
                continue
            if item.archived:
                archive_refs[item.owner_id, item.category, row[key]].add(tuple(row.values()))
            else:
                references[item.owner_id][item.category][row[key]].add(tuple(row.values()))
    for (owner, category, key), values in archive_refs.items():
        references[owner][category].setdefault(key, values)

    detail = {
        item.id: inspect_rows(item.category, parsed[item.id], references[item.owner_id], today)
        for item in current
    }
    counts = Counter({kind: 0 for kind in ISSUES})
    failed = 0
    for rows in detail.values():
        failed += len(rows)
        for _, _, checks in rows:
            counts.update({kind for kind, _ in checks})
    return sum(map(len, parsed.values())), failed, dict(counts), detail


def ratio(part, total):
    return part / total if total else 0.0


def assess(items, read, config, today):
    current, archived, checksums = {}, {}, {}
    versions = defaultdict(set)
    duplicates, stale, overdue, copies = set(), set(), set(), set()
    breakdown = {key: Counter() for key in ("category", "department", "format")}
    total = sum(item.stored_size for item in items)
    active = sum(item.size for item in items if not item.archived)
    packed = sum(item.packed_size for item in items)
    for item in sorted(items, key=lambda item: (bool(item.archived), priority(item))):
        versions[group(item)].add(item.version)
        if item.kind == "original":
            versions_in_scope = archived if item.archived else current
            versions_in_scope.setdefault(group(item), item)
        if item.checksum in checksums:
            duplicates.add(item.id)
        checksums.setdefault(item.checksum, item.id)
        if (today - item.accessed).days >= config["inactive"]:
            stale.add(item.id)
        if expired(item, config, today):
            overdue.add(item.id)
        if item.kind != "original":
            copies.add(item.id)
        for key, label in (("category", item.category), ("department", item.department),
                           ("format", "CSV")):
            breakdown[key][label] += item.stored_size

    count, failed, quality, detail = build_quality(current.values(), archived.values(), read, today)
    def size(ids):
        return sum(item.stored_size for item in items if item.id in ids)

    redundant = size(duplicates | copies)
    rough_compression = ratio(packed, sum(item.size for item in items))
    scores = {
        "volume": min(1.0, ratio(config["budget_kib"] * 1024, active)) if active else 1.0,
        "redundancy": 1 - ratio(redundant, total),
        "freshness": 1 - ratio(size(stale | overdue), total),
        "quality": 1 - ratio(failed, count),
    }
    # Без строк оценка качества отсутствует. Оставшиеся веса нормируются.
    usable = {key: weight for key, weight in WEIGHTS.items() if key != "quality" or count}
    index = 100 * sum(scores[key] * weight for key, weight in usable.items()) / sum(usable.values())
    ages = [(today - item.created).days for item in items]
    plan = []
    for item in sorted(items, key=lambda item: item.name):
        if item.archived and item.id in overdue:
            plan.append((item, "Проверить возможность удаления после истечения срока", item.stored_size))
        elif not item.archived and item.id in duplicates | stale | overdue | copies:
            saving = max(0, item.size - item.packed_size)
            plan.append((item, "Рассмотреть сжатое архивирование", saving))
    quality_gain = 100 * WEIGHTS["quality"] * ratio(failed, count)
    return {
        "quality_gain": quality_gain,
        "index": index if items else None, "scores": scores, "count": len(items),
        "total": total, "active": active, "breakdown": breakdown, "rows": count,
        "failed": failed, "quality": quality, "detail": detail, "plan": plan,
        "duplicate_count": len(duplicates), "duplicate_ids": duplicates,
        "duplicate_share": ratio(size(duplicates), total),
        "copy_share": ratio(size(copies), total),
        "backup_share": ratio(size({i.id for i in items if i.kind == "backup"}), total),
        "derived_share": ratio(size({i.id for i in items if i.kind == "copy"}), total),
        "stale_share": ratio(size(stale), total), "overdue_share": ratio(size(overdue), total),
        "compression": rough_compression, "age_mean": ratio(sum(ages), len(ages)),
        "age_max": max(ages, default=0), "waste": size(duplicates | copies | stale | overdue),
        "saving": sum(line[2] for line in plan), "versions": sum(len(numbers) > 1 for numbers in versions.values()),
    }
