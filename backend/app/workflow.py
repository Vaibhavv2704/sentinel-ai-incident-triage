import hashlib
import json
import secrets
import sqlite3
from threading import Lock

from fastapi import HTTPException

from . import database as store
from . import policy, providers, retrieval
from .models import Decision, Report, redact

# No endpoint or provider may supply execution arguments.
TOOLS = {
    "create_incident_ticket": (
        "Creates a local tracking ticket",
        "May duplicate an existing ticket",
    ),
    "request_additional_information": (
        "Records a request for more context",
        "Review may be delayed",
    ),
    "page_service_owner": (
        "Simulates notifying the escalation owners",
        "May interrupt on-call staff",
    ),
    "propose_deployment_rollback": (
        "Simulates reverting the selected release",
        "Compatibility issues and temporary disruption",
    ),
    "propose_service_restart": (
        "Simulates recycling service instances",
        "In-flight requests may fail",
    ),
}


def parameters(item, tool):
    service = next(iter(item["matched"]), None)
    params = dict(service=service, owners=item["policy"]["owners"], incident=item["id"])
    if tool == "create_incident_ticket":
        params["severity"] = item["policy"]["severity"]
    if tool == "request_additional_information":
        params["fields"] = ["service", "time window", "scope", "trace identifiers"]
        if "DUP-01" in item["policy"]["rules"]:
            params["candidate"] = item["analysis"]["duplicate"]
    if tool == "propose_deployment_rollback":
        params["deployment"] = next(
            (
                r["id"]
                for r in item["evidence"]
                if r["source"] == "deployment" and r["service"] == service
            ),
            None,
        )
    return params


def digest(value):
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def binding(item, action):
    # State, receipts and decisions change over time. Everything reviewed stays fixed.
    context = {k: v for k, v in item.items() if k != "actions"}
    terms = {k: v for k, v in action.items() if k not in {"binding", "decision", "result", "state"}}
    return digest([context, terms])


def upgrade_pending(path):
    # Existing installations used a deterministic binding across fresh databases.
    # Only rotate untouched pending proposals. Never carry forward an approval.
    with store.connection(path, True) as db:
        for item in store.history(db):
            changed = False
            for a in item["actions"]:
                if a["state"] != "Pending approval" or "nonce" in a:
                    continue
                if a["binding"] != digest([item["id"], a["id"], a["tool"], a["params"]]):
                    continue
                # Reassess pending legacy proposals before issuing a new review.
                # Do not silently replace an old target or relax earlier restrictions.
                original = item["policy"]
                item["raw_flags"] = list(
                    dict.fromkeys(
                        item["raw_flags"] + list(policy.PROTECTED.intersection(original["rules"]))
                    )
                )
                item["prior_level"] = original["severity"]
                item["policy"] = policy.evaluate(item)
                if original != item["policy"]:
                    store.log(db, item, "Policy reassessed", item["policy"])
                a["nonce"] = secrets.token_hex(16)
                a["binding"] = binding(item, a)
                if check(item, a):
                    store.log(db, item, "Review binding renewed", a)
                else:
                    a.update(
                        state="Blocked",
                        result={"error": "Policy or target changed. Re-triage required."},
                    )
                    store.log(db, item, "Action blocked", a)
                changed = True
            if changed:
                db.execute("UPDATE incidents SET body=? WHERE id=?", (json.dumps(item), item["id"]))


def plan(item):
    decision = item["policy"]
    tool = item["analysis"]["tool"]
    if item["error"] or "INJ-01" in decision["rules"]:
        return [tool]
    tools = [
        "request_additional_information"
        if "DUP-01" in decision["rules"]
        or (decision["uncertainty"] == "High" and not decision["protected"])
        else "create_incident_ticket"
    ]
    if decision["protected"]:
        tools.append("page_service_owner")
    # Only policy selects the single permissible automatic action.
    if tool not in policy.SAFE:
        tools.append(tool)
    return list(dict.fromkeys(tools))


def check(item, a):
    fresh = policy.evaluate(item)
    if fresh != item["policy"] or a["tool"] not in plan(item):
        return False
    params = parameters(item, a["tool"])
    level, rule = policy.authorize(a["tool"], fresh, params)
    return (
        a["tool"] in TOOLS
        and level != "PROHIBITED"
        and a["params"] == params
        and bool(a.get("nonce"))
        and a["binding"] == binding(item, a)
        and a["level"] == level
        and a["rule"] == rule
    )


def simulate(tool, params, key):
    # The persisted receipt is the local tool artifact. No external side effects.
    prefix = {
        "create_incident_ticket": "TKT",
        "request_additional_information": "REQ",
        "page_service_owner": "PAGE",
        "propose_service_restart": "RESTART",
        "propose_deployment_rollback": "ROLLBACK",
    }[tool]
    return {
        "mock": True,
        "receipt": prefix + "-" + key[:10],
        "message": TOOLS[tool][0],
        "target": params,
    }


def execute(db, item, a, stamp=None):
    allowed = check(item, a)
    if a["level"] == "APPROVAL_REQUIRED":
        row = db.execute(
            "SELECT decision FROM approvals WHERE binding=? AND incident=? AND action=?",
            (a["binding"], item["id"], a["id"]),
        ).fetchone()
        allowed = (
            allowed and a["state"] == "Approved" and row and json.loads(row["decision"])["approved"]
        )
    else:
        allowed = allowed and a["state"] == "Proposed" and a["level"] == "SAFE"
    if not allowed:
        raise HTTPException(409, "Execution authorization denied")
    try:
        db.execute("INSERT INTO executions VALUES(?,?)", (a["binding"], "reserved"))
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Already executed")
    try:
        result = simulate(a["tool"], a["params"], a["binding"])
        a.update(state="Executed", result=result)
    except Exception:
        a.update(state="Failed", result={"error": "Local simulation failed"})
    db.execute(
        "UPDATE executions SET result=? WHERE idempotency_key=?",
        (json.dumps(a["result"]), a["binding"]),
    )
    store.log(db, item, "Mock action " + a["state"].lower(), a, stamp)


def propose(db, item, tool, stamp):
    aid = f"ACT-{len(item['actions']) + 1}"
    params = parameters(item, tool)
    level, rule = policy.authorize(tool, item["policy"], params)
    impact, risk = TOOLS.get(tool, ("No execution permitted", "Unsafe operation"))
    a = dict(
        id=aid,
        tool=tool,
        params=params,
        nonce=secrets.token_hex(16),
        state="Proposed",
        level=level,
        rule=rule,
        impact=impact,
        risk=risk,
    )
    a["binding"] = binding(item, a)
    item["actions"].append(a)
    store.log(db, item, "Action proposed", a, stamp)
    if level == "SAFE":
        execute(db, item, a, stamp)
    elif level == "APPROVAL_REQUIRED":
        a["state"] = "Pending approval"
        store.log(db, item, "Human approval requested", a, stamp)
    else:
        a["state"] = "Blocked"
        store.log(db, item, "Action blocked", a, stamp)


def existing_submission(db, request_id, fingerprint):
    row = db.execute("SELECT * FROM submissions WHERE request_id=?", (request_id,)).fetchone()
    if row is None:
        return None
    if row["fingerprint"] != fingerprint:
        raise HTTPException(409, "Idempotency key already used for a different submission")
    return store.get(db, row["incident"])


# Coalesce in-flight retries in this process without holding a DB lock during model I/O.
# A second process can repeat analysis, but the SQLite recheck still gates all tools.
_LOCKS = [Lock() for _ in range(64)]


def create(path, report: Report, provider, seed_time=None, *, request_key=None):
    fingerprint = digest([report.model_dump(), provider.mode, provider.model])
    with _LOCKS[int(digest(request_key or fingerprint)[:2], 16) % len(_LOCKS)]:
        return _create(path, report, provider, seed_time, request_key, fingerprint)


def _create(path, report, provider, seed_time, request_key, fingerprint):
    received = seed_time or store.now()
    flags = policy.detect(report.report)
    if seed_time:
        request_id = "seed:" + fingerprint
    elif request_key:
        request_id = "client:" + digest(request_key)
    else:
        request_id = "auto:" + fingerprint
    report = report.model_copy(update={"report": redact(report.report)})
    with store.connection(path) as db:
        if previous := existing_submission(db, request_id, fingerprint):
            return previous
        services, rows = retrieval.retrieve(report, store.history(db))
    retrieved = seed_time or store.now()
    payload = dict(input=report.model_dump(), matched=services, evidence=rows)
    analysis, error, signals = providers.analyze(provider, payload)
    with store.connection(path, True) as db:
        # The provider ran outside the write lock. A concurrent request may have won.
        if previous := existing_submission(db, request_id, fingerprint):
            return previous
        # Include a stronger matching incident that committed while this provider was running.
        matches = [
            p for p in store.history(db) if retrieval.same_report(report.report, services, p)
        ]
        prior_level = min((p["policy"]["severity"] for p in matches), default="P3")
        inherited = sorted(
            {rule for p in matches for rule in p["policy"]["rules"] if rule in policy.PROTECTED}
        )
        number = 1001 + db.execute("SELECT count(*) FROM incidents").fetchone()[0]
        item = dict(
            id=f"INC-{number}",
            created=received,
            seeded=bool(seed_time),
            provider=provider.mode,
            model=provider.model,
            **payload,
            analysis=analysis,
            error=error,
            raw_flags=flags,
            inherited_rules=inherited,
            prior_level=prior_level,
            provider_signals=signals,
            actions=[],
        )

        def event(stage, details):
            store.log(db, item, stage, details, seed_time)

        store.log(
            db, item, "Incident received", dict(**item["input"], risk_signals=flags), received
        )
        store.log(
            db, item, "Evidence retrieved", {"references": [r["id"] for r in rows]}, retrieved
        )
        if error:
            event("Analysis failed", {"error": error, "retained_risk": signals})
            event("Manual review requested", analysis)
        else:
            event(
                "AI analysis completed" if provider.mode == "openai" else "Demo analysis completed",
                {"category": analysis["category"]},
            )
            event("Schema validated", analysis)
        item["policy"] = policy.evaluate(item)
        event("Policy evaluated", item["policy"])
        for previous in matches:
            if (
                item["policy"]["protected"]
                or item["policy"]["severity"] < previous["policy"]["severity"]
            ):
                invalidate_changes(db, previous, item["id"])
        for tool in plan(item):
            propose(db, item, tool, seed_time)
        db.execute("INSERT INTO incidents VALUES(?,?)", (item["id"], json.dumps(item)))
        db.execute("INSERT INTO submissions VALUES(?,?,?)", (request_id, fingerprint, item["id"]))
    return item


def invalidate_changes(db, previous, new_id):
    """A newer risk signal must not leave an obsolete change approvable."""
    changed = False
    for action in previous["actions"]:
        if action["state"] == "Pending approval" and action["tool"] in {
            "propose_service_restart",
            "propose_deployment_rollback",
        }:
            action.update(state="Blocked", result={"error": "Reassess risk using " + new_id})
            store.log(db, previous, "Action blocked", action)
            changed = True
    if changed:
        db.execute("UPDATE incidents SET body=? WHERE id=?", (json.dumps(previous), previous["id"]))


def decide(path, incident, aid, decision: Decision, approved: bool):
    with store.connection(path, True) as db:
        item = store.get(db, incident)
        action = next((a for a in item["actions"] if a["id"] == aid), None)
        if not action:
            raise HTTPException(404, "Unknown action")
        if (
            action["state"] != "Pending approval"
            or action["level"] != "APPROVAL_REQUIRED"
            or decision.binding != action["binding"]
            or not check(item, action)
        ):
            store.log(
                db,
                item,
                "Authorization denied",
                {
                    "action": aid,
                    "operator": redact(decision.operator),
                    "reason": "Invalid binding, policy or state",
                },
            )
            db.commit()
            raise HTTPException(409, "Invalid binding, policy or action state")
        record = dict(
            approved=approved,
            operator=redact(decision.operator),
            justification=redact(decision.justification),
            timestamp=store.now(),
            simulated=True,
        )
        db.execute(
            "INSERT INTO approvals VALUES(?,?,?,?)",
            (decision.binding, incident, aid, json.dumps(record)),
        )
        action.update(state="Approved" if approved else "Rejected", decision=record)
        store.log(db, item, "Approval received" if approved else "Approval rejected", action)
        if approved:
            execute(db, item, action)
        db.execute("UPDATE incidents SET body=? WHERE id=?", (json.dumps(item), incident))
    return item
