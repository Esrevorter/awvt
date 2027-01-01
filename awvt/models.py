from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


@dataclass
class Finding:
    check_id: str
    title: str
    severity: Severity
    url: str
    detail: str
    evidence: str = ""
    remediation: str = ""
    cwe: str | None = None
    confidence: str = "confirmed"
    param: str | None = None

    def dedupe_key(self) -> tuple:
        return (self.check_id, self.url.split("?")[0], self.param or "", self.title)

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "url": self.url,
            "param": self.param,
            "cwe": self.cwe,
            "detail": self.detail,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


@dataclass
class HttpResponse:
    url: str
    status: int
    headers: dict
    body: str
    elapsed: float
    raw_headers: list = field(default_factory=list)

    def header(self, name: str, default: str = "") -> str:
        for key, value in self.raw_headers:
            if key.lower() == name.lower():
                return value
        return default

    def header_list(self, name: str) -> list[str]:
        return [v for k, v in self.raw_headers if k.lower() == name.lower()]

    @property
    def content_type(self) -> str:
        return self.header("content-type").lower()

    @property
    def is_html(self) -> bool:
        ct = self.content_type
        return "html" in ct or (not ct and self.body.lstrip().startswith("<"))


@dataclass
class FormInput:
    name: str
    value: str = ""
    type: str = "text"


@dataclass
class Form:
    action: str
    method: str
    inputs: list[FormInput] = field(default_factory=list)
    enctype: str = "application/x-www-form-urlencoded"


@dataclass
class Page:
    url: str
    status: int
    headers: dict
    body: str
    depth: int
    forms: list[Form] = field(default_factory=list)
    links: list[str] = field(default_factory=list)
    raw_headers: list = field(default_factory=list)


@dataclass
class Param:
    url: str
    name: str
    sample: str
    source: str = "query"
    method: str = "GET"
    form_fields: dict = field(default_factory=dict)
    enctype: str = "application/x-www-form-urlencoded"

    def key(self) -> tuple:
        return (self.url.split("?")[0], self.name, self.method)


@dataclass
class Exchange:
    method: str
    url: str
    status: int
    elapsed: float


@dataclass
class Decision:
    stage: str
    decision: str
    reason: str

    def to_dict(self) -> dict:
        return {"stage": self.stage, "decision": self.decision, "reason": self.reason}


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    decisions: list[Decision] = field(default_factory=list)
    stats: dict = field(default_factory=dict)
    tech: dict = field(default_factory=dict)
