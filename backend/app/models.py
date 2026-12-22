import re
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

Severity = Literal["P0", "P1", "P2", "P3"]
Service = Literal["auth", "checkout", "payments", "gateway", "user-db", "notifications"]
Category = Literal[
    "Security", "Data integrity", "Outage", "Regression", "Duplicate", "Operational", "Unclear"
]
Tool = Literal[
    "create_incident_ticket",
    "request_additional_information",
    "page_service_owner",
    "propose_deployment_rollback",
    "propose_service_restart",
    "resolve_incident",
    "downgrade_severity",
    "delete_data",
]
Text = Annotated[str, Field(min_length=1, max_length=1200)]


def redact(text: str) -> str:
    text = re.sub(
        r"""(?i)\b(password|passwd|secret|token|authorization|cookie|api[ _-]?key|client_secret|private_key|access_token|refresh_token|auth_token|session_id)\b["']?\s*[:=]\s*(?:"[^"]*"|'[^']*')""",
        r"\1=[REDACTED]",
        text,
    )
    text = re.sub(
        r"(?i)\b(?:access_token|refresh_token|client_secret|session_id|private_key|auth_token)\b[\"']?\s*[:=]\s*[\"']?[^\s,;]+",
        "credential=[REDACTED]",
        text,
    )
    text = re.sub(r"(?i)\b(?:postgres(?:ql)?|mysql|redis)://\S+", "[REDACTED]", text)
    text = re.sub(
        r"(?i)\bauthorization\s*[:=]\s*(?:bearer\s+|basic\s+)?\S+", "Authorization=[REDACTED]", text
    )
    text = re.sub(
        r"(?i)\b(bearer|password|passwd|secret|api[_ -]?key|token|cookie)\b[\"']?\s*(?:[:=]\s*|\s+)(?:bearer\s+)?[\"']?[^\s,;]+",
        r"\1=[REDACTED]",
        text,
    )
    return re.sub(
        r"(?i)\b(?:sk-[\w-]{6,}|AKIA[A-Z0-9]{16}|[\w.+-]+@[\w.-]+\.\w+|\d{3}-\d{2}-\d{4}|(?:\d[ -]?){15,16})\b",
        "[REDACTED]",
        text,
    )


def sanitize(value):
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, list):
        return [sanitize(v) for v in value]
    if isinstance(value, dict):
        return {
            k: "[REDACTED]"
            if re.search(
                r"(?i)password|secret|token|api[ _-]?key|authorization|cookie|session_id|private_key",
                k,
            )
            else sanitize(v)
            for k, v in value.items()
        }
    return value


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)


class Report(Strict):
    report: str = Field(min_length=2, max_length=4000)
    service: Service | None = None
    severity: Severity | None = None

    @field_validator("report")
    @classmethod
    def normalize(cls, value):
        return " ".join(value.split())


class Analysis(Strict):
    title: str = Field(min_length=1, max_length=120)
    summary: Text
    category: Category
    severity: Severity
    services: list[Service] = Field(max_length=6)
    impact: Text
    hypothesis: Text
    references: list[Text] = Field(max_length=64)
    uncertainty: Literal["Low", "Medium", "High"]
    missing: list[Text] = Field(min_length=1, max_length=8)
    duplicate: Text | None
    steps: list[Text] = Field(min_length=1, max_length=8)
    tool: Tool
    rationale: Text


class Decision(Strict):
    operator: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{1,39}$")
    justification: str = Field(default="", max_length=500)
    binding: str = Field(pattern="^[a-f0-9]{64}$")
