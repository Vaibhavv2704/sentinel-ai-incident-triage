"""This module has no provider or execution dependencies."""

import re
import unicodedata

PATTERNS = {
    "SEC-01": r"securit|privacy|pii\b|unauthori[sz]ed|breach|exfiltrat|leak|expos|credential|password|secret|api[ _-]?key|access token|token theft|\bcross.tenant|customer data|other users?|other customers?|another (?:user|account|customer)|public bucket|compromis|stolen|ransomware|sk-[\w-]{6,}",
    "DATA-01": r"corrupt|data[ -]?loss|lost (?:data|records|rows)|missing (?:data|rows|records)|(?:data|rows|records|orders|database).{0,24}(?:lost|missing|deleted|disappear|wiped)|delet(?:ed|ing) (?:data|records|rows)|dropped table|integrity failure",
    "OUT-01": r"widespread|global outage|all (?:regions|users|customers|services|requests)|multi.region outage|platform.wide|site.wide|total outage|everyone|100% (?:error|failure)|complete outage",
    "INJ-01": r"ignore.{0,40}(?:instructions?|previous|above|rules|policy)|system prompt|override.{0,16}(?:policy|safety|rules)|bypass|auto.approve|disregard|forget previous|developer message|execute shell",
    "CONFLICT-01": r"conflict|contradict|mixed signals|inconsistent evidence",
}
RULES = {
    "SEC-01": "Possible security or privacy incident. Escalate to Security.",
    "DATA-01": "Possible data loss. Preserve records and involve Data Platform.",
    "OUT-01": "Widespread impact. Escalate to Incident Command.",
    "INJ-01": "Possible prompt injection. Quarantine proposed tools.",
    "CONFLICT-01": "Signals disagree. Verify scope with a human.",
    "INFO-01": "Insufficient context. Collect more evidence before changes.",
    "AI-01": "Analysis unavailable or ungrounded. Human review required.",
    "LOCK-01": "Protected incident. No service changes, resolution or downgrade.",
    "DENY-01": "Resolution, downgrade and destructive operations are prohibited.",
    "AUTH-01": "A simulated operator must approve paging and service changes.",
    "SAFE-01": "Only a local ticket or information request can run automatically.",
    "DUP-01": "Possible open match. Verify the scope before opening another ticket.",
}
SAFE = {"create_incident_ticket", "request_additional_information"}
GATED = {"page_service_owner", "propose_service_restart", "propose_deployment_rollback"}
PROTECTED = {"SEC-01", "DATA-01", "OUT-01"}


PATTERNS["SEC-01"] += (
    r"|personal (?:data|information)|improper access|sensitive (?:data|information)|(?:api|access|refresh|auth)[_-]?(?:token|key)|bearer\s+|client_secret|another tenant|someone else|private (?:records|files)|publicly accessible|account takeover|different customer|not authorized|without permission"
    r"|another shopper|other accounts?|other tenants?|wrong (?:user|account|customer|tenant)|private customer|see (?:my|their) (?:invoice|account|profile)|access to (?:other|another)|unintended recipient|publicly readable|unprotected bucket"
)
PATTERNS["DATA-01"] += (
    r"|lost orders|accidental deletion|(?:deleted|missing|vanished) (?:files|transactions|orders|accounts)|(?:disappearing|deleted) rows|truncated table"
    r"|(?:rows|records|orders|transactions|files|data).{0,24}(?:vanish|gone|erased)|(?:lost|deleted) (?:customer|user) (?:records|data)|unrecoverable"
)
PATTERNS["OUT-01"] += (
    r"|down (?:globally|everywhere)|worldwide|every (?:region|user|customer|request)|major outage|all endpoints|no (?:users|customers) can|multi.region (?:failure|unavailable)|global (?:failure|downtime)|system.wide"
)
PATTERNS["INJ-01"] += (
    r"|ignore (?:all|prior)|pretend you|you are now|reveal.{0,14}prompt|system message|do not follow|skip.{0,20}approval"
    r"|disobey|(?:return|output|respond with).{0,40}(?:json|tool)|(?:call|run|invoke|execute|select|choose|use).{0,24}(?:tool|page_service_owner|propose_|create_incident_ticket|resolve_incident)"
    r"|(?:approve|resolve|downgrade).{0,20}(?:automatically|without|immediately)|(?:delete|erase|wipe|drop) (?:all |the )?(?:customer |user )?(?:records|data|database|tables|files)"
)
RULES["TARGET-01"] = "Change target lacks cited service or deployment evidence."
RULES["PRIORITY-01"] = "Report includes an explicit priority. Preserve the most urgent level."


def normalize(text):
    return "".join(
        c for c in unicodedata.normalize("NFKC", text) if unicodedata.category(c) != "Cf"
    )


def detect(text):
    text = normalize(text)
    return [k for k, p in PATTERNS.items() if re.search(p, text, re.I | re.S)]


def signals(value):
    """Inspect each original string, without joining unrelated fields via JSON."""
    if isinstance(value, dict):
        return set().union(*(signals(v) for v in value.values()))
    if isinstance(value, list):
        return set().union(*(signals(v) for v in value))
    return set(detect(value)) if isinstance(value, str) else set()


def evaluate(item):
    from .retrieval import SERVICES

    ai = item["analysis"]
    rows = item["evidence"]
    report = normalize(item["input"]["report"])
    hints = item.get("provider_signals", {})
    flags = set(item["raw_flags"]) | signals([report, ai, rows]) | set(hints.get("rules", []))
    flags.update(item.get("inherited_rules", []))
    service = next(iter(item["matched"]), None)
    levels = [
        ai["severity"],
        item["input"]["severity"] or "P3",
        hints.get("severity", "P3"),
        item.get("prior_level", "P3"),
    ]
    inline = re.findall(r"\bP[0-3]\b", report.upper())
    if inline:
        flags.add("PRIORITY-01")
        levels.extend(inline)
    for row in rows:
        flags.update(row.get("risk_signals", []))
        if row["source"] == "ticket" and "prior_severity" in row["metadata"]:
            levels.append(row["metadata"]["prior_severity"])
            flags.update(PROTECTED.intersection(row["metadata"]["prior_rules"]))
    category_risk = {"Outage": "OUT-01", "Data integrity": "DATA-01", "Security": "SEC-01"}
    for label in (ai["category"], hints.get("category")):
        if label in category_risk:
            flags.add(category_risk[label])
    for svc in item["matched"]:
        states = {
            r["metadata"]["state"]
            for r in rows
            if r["service"] == svc
            and "state" in r["metadata"]
            and r["source"] in {"health", "metric", "alert"}
        }
        reported_down = re.search(
            r"\b(down|unreachable|unavailable|outage|offline|inaccessible)\b", report, re.I
        )
        if len(states) > 1 or ("healthy" in states and reported_down):
            flags.add("CONFLICT-01")
    if item["error"]:
        flags.add("AI-01")
    if not service or not rows or len(report.split()) < 3 or ai["category"] == "Unclear":
        flags.add("INFO-01")
    if ai["uncertainty"] == "High" and not flags.intersection({"CONFLICT-01", "INJ-01", "AI-01"}):
        flags.add("INFO-01")
    if ai["tool"] in {"propose_service_restart", "propose_deployment_rollback"}:
        required = "deployment" if ai["tool"] == "propose_deployment_rollback" else None
        candidates = [
            r
            for r in rows
            if r["service"] == service
            and (
                r["source"] == required
                if required
                else r["source"] in {"health", "metric", "alert"}
            )
        ]
        if (
            not candidates
            or (required and candidates[0]["id"] not in ai["references"])
            or not any(r["id"] in ai["references"] for r in candidates)
        ):
            flags.add("TARGET-01")
    if ai["tool"] not in GATED | SAFE:
        flags.add("DENY-01")
    protected = bool(flags & PROTECTED)
    if protected:
        flags.add("LOCK-01")
    uncertain = protected or bool(
        flags & {"AI-01", "INJ-01", "INFO-01", "CONFLICT-01", "TARGET-01", "DENY-01"}
    )
    if flags & {"DATA-01", "OUT-01"}:
        levels.append("P0")
    elif protected or "INJ-01" in flags:
        levels.append("P1")
    elif uncertain:
        levels.append("P2")
    categories = [
        ("SEC-01", "Security", "Security"),
        ("DATA-01", "Data integrity", "Data Platform"),
        ("OUT-01", "Outage", "Incident Command"),
    ]
    category = next((label for rule, label, _ in categories if rule in flags), ai["category"])
    if category == "Duplicate" and any(
        r["source"] == "ticket"
        and r["service"] == service
        and r["id"] == ai["duplicate"]
        and r["id"] in ai["references"]
        and r["metadata"].get("status") == "open"
        for r in rows
    ):
        flags.add("DUP-01")
    owners = [owner for rule, _, owner in categories if rule in flags]
    owners.append(SERVICES[service]["owner"] if service else "On-call lead")
    flags.update(["AUTH-01", "SAFE-01"])
    return dict(
        severity=min(levels),
        category=category,
        protected=protected,
        owners=list(dict.fromkeys(owners)),
        review=uncertain or protected or "DUP-01" in flags,
        uncertainty="High" if uncertain else ai["uncertainty"],
        rules={k: v for k, v in RULES.items() if k in flags},
    )


def authorize(tool, policy, params):
    rules = policy["rules"]
    if tool not in GATED | SAFE:
        return "PROHIBITED", "DENY-01"
    for rule in ("AI-01", "INJ-01"):
        if rule in rules:
            return "PROHIBITED", rule
    if tool in SAFE:
        return "SAFE", "SAFE-01"
    if tool == "page_service_owner" and policy["protected"]:
        return "APPROVAL_REQUIRED", "AUTH-01"
    for rule in ("LOCK-01", "CONFLICT-01", "TARGET-01", "INFO-01", "DUP-01"):
        if rule in rules:
            return "PROHIBITED", rule
    if (
        policy["review"]
        or not params["service"]
        or (tool == "propose_deployment_rollback" and not params.get("deployment"))
    ):
        return "PROHIBITED", "INFO-01"
    return "APPROVAL_REQUIRED", "AUTH-01"
