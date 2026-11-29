"""Детерминированный источник для демонстрации и учебного эксперимента."""

import csv
from datetime import timedelta
from io import StringIO
import json
from pathlib import Path

from quality import SCHEMAS


def csv_bytes(category, rows):
    output = StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(SCHEMAS[category])
    writer.writerows(rows)
    return output.getvalue().encode("utf-8")


def generate(root, today, clean=False):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)

    def date_ago(days):
        return (today - timedelta(days=days)).isoformat()

    policies, claims, payments = [], [], []
    for i in range(1, 241):
        policies.append([f"P{i:03}", date_ago(150), date_ago(-215), 5000 + i * 25, "active"])
        if i <= 150:
            claims.append([f"C{i:03}", f"P{i:03}", date_ago(40), 17000 + i * 125, "approved"])
        if i <= 110:
            payments.append([f"T{i:03}", f"C{i:03}", date_ago(25), 9500 + i * 65, "paid"])

    if not clean:
        policies[2][3] = ""
        policies[9][2] = date_ago(160)
        policies[15][3] = 300_000
        policies.append([policies[20][0], date_ago(140), date_ago(-215), 6900, "active"])
        claims[4][1] = "P999"
        claims[11][2] = "неизвестно"
        claims[18][2] = date_ago(190)
        claims[28][4] = "rejected"
        claims[34][3] = 800_000
        payments[7][4] = ""
        payments[16][3] = -100
        payments[25][3] = 900_000
        payments[39][2] = date_ago(55)

    files = {
        "policies_v2.csv": ("policies", policies, 75, 10),
        "claims_v2.csv": ("claims", claims, 65, 8),
        "payments_v2.csv": ("payments", payments, 50, 5),
    }
    if not clean:
        files.update({
            "policies_v2_copy.csv": ("policies", policies, 65, 210),
            "policies_v1.csv": ("policies", policies[:200], 630, 590),
            "claims_v1_backup.csv": ("claims", claims[:120], 420, 370),
            "payments_v1_copy.csv": ("payments", payments[:80], 400, 395),
        })

    manifest = {}
    for name, (category, rows, age, inactive) in files.items():
        path = root / name
        path.write_bytes(csv_bytes(category, rows))
        # Обращение раньше создания модели файла невозможно.
        age = max(age, inactive)
        manifest[name] = {
            "created": date_ago(age), "modified": date_ago(max(0, age - 3)),
            "accessed": date_ago(inactive),
        }
    (root / "inventory.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
