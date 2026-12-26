"""Data models shared by the passive website scanner and source inspector."""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class SourceResource:
    """A fetched public resource or source-map-embedded source."""

    url: str
    content: str = field(repr=False, compare=False)
    kind: str
    media_type: str
    fetch_url: str = field(repr=False, compare=False, default="")
    saveable: bool = False
    raw_bytes: bytes | None = field(repr=False, compare=False, default=None)


@dataclass(frozen=True)
class WebFinding:
    """A report-safe website finding; evidence is always masked."""

    resource_url: str
    line: int
    finding_type: str
    confidence: float
    masked_evidence: str
    remediation: str


@dataclass
class WebScanResult:
    """Fetched resources, deduplicated findings, and safe diagnostics."""

    resources: list[SourceResource] = field(default_factory=list)
    findings: list[WebFinding] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
