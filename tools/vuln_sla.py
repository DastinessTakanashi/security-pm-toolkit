#!/usr/bin/env python3
"""vuln_sla.py — приоритизация уязвимостей и расчёт сроков исправления по SLA.

Читает CSV со списком уязвимостей, определяет уровень критичности по CVSS,
считает дедлайн по политике SLA, помечает просроченные находки и печатает
отчёт в markdown.

Зависимостей нет, работает офлайн, только стандартная библиотека Python 3.9+.

Пример:
    python tools/vuln_sla.py --input tools/sample_vulnerabilities.csv
    python tools/vuln_sla.py --input tools/sample_vulnerabilities.csv --today 2026-12-09
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import sys
from collections import Counter
from pathlib import Path

# Политика SLA: сколько дней даётся на исправление по каждому уровню.
SLA_DAYS: dict[str, int] = {
    "Critical": 7,
    "High": 30,
    "Medium": 90,
    "Low": 180,
    "Info": 365,
}

# Границы CVSS v3.1 / v4.0 (совпадают).
SEVERITY_BANDS: tuple[tuple[float, str], ...] = (
    (9.0, "Critical"),
    (7.0, "High"),
    (4.0, "Medium"),
    (0.1, "Low"),
)

REQUIRED_COLUMNS = {"id", "asset", "title", "cvss", "discovered", "status"}
CLOSED_STATUSES = {"fixed", "false_positive"}


def severity_from_cvss(score: float) -> str:
    """Вернуть уровень критичности по числу CVSS."""
    for threshold, name in SEVERITY_BANDS:
        if score >= threshold:
            return name
    return "Info"


def load_rows(path: Path) -> list[dict[str, str]]:
    """Прочитать CSV и проверить, что нужные колонки на месте."""
    with path.open(encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        missing = REQUIRED_COLUMNS - set(reader.fieldnames or [])
        if missing:
            raise ValueError(
                "в CSV нет обязательных колонок: " + ", ".join(sorted(missing))
            )
        return [row for row in reader]


def build_report(rows: list[dict[str, str]], today: dt.date) -> str:
    """Собрать markdown-отчёт по списку уязвимостей."""
    rank = {name: index for index, (_, name) in enumerate(SEVERITY_BANDS)}
    rank["Info"] = len(rank)

    items: list[dict] = []
    for row in rows:
        try:
            score = float(row["cvss"])
        except (TypeError, ValueError):
            raise ValueError(f"{row.get('id', '?')}: CVSS должен быть числом")
        if not 0.0 <= score <= 10.0:
            raise ValueError(f"{row.get('id', '?')}: CVSS вне диапазона 0..10")

        discovered = dt.date.fromisoformat(row["discovered"].strip())
        severity = severity_from_cvss(score)
        due = discovered + dt.timedelta(days=SLA_DAYS[severity])
        status = row["status"].strip().lower()

        items.append(
            {
                "id": row["id"].strip(),
                "asset": row["asset"].strip(),
                "title": row["title"].strip(),
                "score": score,
                "severity": severity,
                "discovered": discovered,
                "due": due,
                "status": status,
                "days_left": (due - today).days,
                "overdue": status == "open" and today > due,
            }
        )

    items.sort(key=lambda item: (rank[item["severity"]], item["due"], item["id"]))

    total = len(items)
    overdue = [item for item in items if item["overdue"]]
    open_items = [item for item in items if item["status"] == "open"]
    by_severity = Counter(item["severity"] for item in items)

    out: list[str] = []
    out.append(f"# Отчёт по уязвимостям на {today.isoformat()}")
    out.append("")
    out.append(
        f"Всего находок: **{total}**, открытых: **{len(open_items)}**, "
        f"просроченных: **{len(overdue)}**."
    )
    out.append("")

    out.append("## Сводка по критичности")
    out.append("")
    out.append("| Критичность | Всего | Открытых | Просрочено |")
    out.append("|---|---|---|---|")
    for name in ("Critical", "High", "Medium", "Low", "Info"):
        count = by_severity.get(name, 0)
        if count == 0:
            continue
        open_count = sum(
            1 for item in items if item["severity"] == name and item["status"] == "open"
        )
        overdue_count = sum(
            1 for item in items if item["severity"] == name and item["overdue"]
        )
        out.append(f"| {name} | {count} | {open_count} | {overdue_count} |")
    out.append("")

    out.append("## Находки")
    out.append("")
    out.append("| ID | Актив | Уязвимость | CVSS | Критичность | Обнаружена | Дедлайн | Статус |")
    out.append("|---|---|---|---|---|---|---|---|")
    for item in items:
        status = item["status"]
        if item["overdue"]:
            status = f"**просрочено** ({status})"
        elif status == "open":
            status = f"open, осталось {item['days_left']} дн."
        out.append(
            "| {id} | {asset} | {title} | {score:g} | {severity} | {discovered} | "
            "{due} | {status} |".format(
                id=item["id"],
                asset=item["asset"],
                title=item["title"],
                score=item["score"],
                severity=item["severity"],
                discovered=item["discovered"].isoformat(),
                due=item["due"].isoformat(),
                status=status,
            )
        )
    out.append("")

    if overdue:
        out.append("## Требуют внимания")
        out.append("")
        for item in overdue:
            out.append(
                f"- **{item['id']}** ({item['severity']}, {item['score']:g}) — "
                f"{item['asset']}: просрочено на {abs(item['days_left'])} дн."
            )
        out.append("")

    accepted = [item for item in items if item["status"] == "accepted"]
    if accepted:
        out.append("## Приняты как риск")
        out.append("")
        for item in accepted:
            out.append(
                f"- **{item['id']}** ({item['severity']}) — {item['title']}. "
                "Нужен владелец решения и дата пересмотра."
            )
        out.append("")

    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Приоритизация уязвимостей и расчёт дедлайнов по SLA."
    )
    parser.add_argument(
        "--input", required=True, type=Path, help="путь к CSV с уязвимостями"
    )
    parser.add_argument(
        "--today",
        type=dt.date.fromisoformat,
        default=None,
        help="дата расчёта в формате YYYY-MM-DD (по умолчанию — сегодня)",
    )
    args = parser.parse_args(argv)

    # На Windows консоль по умолчанию может быть в cp1251 — принудительно UTF-8,
    # иначе кириллица в отчёте превращается в мусор.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8")

    if not args.input.is_file():
        print(f"файл не найден: {args.input}", file=sys.stderr)
        return 1

    try:
        rows = load_rows(args.input)
        report = build_report(rows, args.today or dt.date.today())
    except ValueError as exc:
        print(f"ошибка в данных: {exc}", file=sys.stderr)
        return 2

    print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
