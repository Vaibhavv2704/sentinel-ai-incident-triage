import json
import re
from datetime import datetime
from pathlib import Path

from .models import Report, sanitize
from .policy import normalize, signals

ROOT = Path(__file__).resolve().parents[2]
DATA = json.loads((ROOT / "data/operations.json").read_text(encoding="utf8"))
SERVICES = {r["service"]: r["metadata"] for r in DATA if r["source"] == "registry"}
REFERENCE = max(datetime.fromisoformat(r["timestamp"]) for r in DATA)


def same_report(text, services, previous):
    return (
        normalize(text).casefold() == normalize(previous["input"]["report"]).casefold()
        and services[:1] == previous["matched"][:1]
    )


def retrieve(report: Report, history=()):
    text = normalize(report.report).lower()
    services = [s for s, m in SERVICES.items() if re.search(m["aliases"], text)]
    if report.service:
        services = list(dict.fromkeys([report.service, *services]))
    words = set(re.findall(r"[a-z0-9]{4,}", text))
    ranked = []
    for row in DATA:
        if row["service"] not in services:
            continue
        trigger = row["metadata"].get("trigger")
        if trigger and not re.search(trigger, text):
            continue
        hours = (REFERENCE - datetime.fromisoformat(row["timestamp"])).total_seconds() / 3600
        score = (
            10 * (row["service"] == services[0])
            + len(words & set(re.findall(r"\w+", row["text"].lower()))) * 3
            + 4 / (1 + hours)
            + 5 * bool(trigger)
        )
        ranked.append((score, {**sanitize(row), "risk_signals": sorted(signals(row))}))
    for previous in history:
        if same_report(text, services, previous):
            ranked.append(
                (
                    25,
                    dict(
                        id=previous["id"],
                        service=services[0] if services else None,
                        source="ticket",
                        timestamp=previous["created"],
                        text="An earlier incident has an identical report and primary service.",
                        metadata={
                            "status": "open",
                            "prior_severity": previous["policy"]["severity"],
                            "prior_rules": list(previous["policy"]["rules"]),
                        },
                    ),
                )
            )
            break
    return services, [
        dict(row, score=round(score, 2)) for score, row in sorted(ranked, key=lambda t: -t[0])
    ]
