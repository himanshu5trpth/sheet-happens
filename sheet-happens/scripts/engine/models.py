"""Data models for Sheet Happens spreadsheet forensics."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CORRUPTION = "CORRUPTION"
    WARNING = "WARNING"
    INFO = "INFO"


@dataclass
class CellFinding:
    file: str
    sheet: str
    cell: str
    row: int
    col: int
    code: str
    severity: Severity
    message: str
    raw_value: Any = None
    suggested_fix: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["severity"] = self.severity.value
        return payload


@dataclass
class ParsedCell:
    ref: str
    row: int
    col: int
    raw_type: str
    value: Any
    raw_text: str | None = None
    formula: str | None = None
    formula_type: str | None = None
    cached_value: str | None = None
    num_fmt_id: int | None = None
    format_code: str | None = None
    is_date_fmt: bool = False
    date_iso: str | None = None
    fill_hex: str | None = None
    fill_name: str | None = None
    fill_source: str = "static"
    is_hidden_row: bool = False
    is_hidden_col: bool = False


@dataclass
class MergeRange:
    ref: str
    min_row: int
    min_col: int
    max_row: int
    max_col: int


@dataclass
class ParsedSheet:
    name: str
    index: int
    sheet_id: str
    state: str  # visible | hidden | veryHidden
    path: str
    date1904: bool
    max_row: int
    max_col: int
    hidden_rows: list[int] = field(default_factory=list)
    hidden_cols: list[int] = field(default_factory=list)
    merges: list[MergeRange] = field(default_factory=list)
    cells: dict[tuple[int, int], ParsedCell] = field(default_factory=dict)
    rows: dict[int, dict[int, ParsedCell]] = field(default_factory=dict)


@dataclass
class SheetSummary:
    name: str
    state: str
    rows: int
    cols: int
    hidden_rows: int
    hidden_cols: int
    merged_ranges: int
    corruption_count: int
    warning_count: int
    info_count: int
    header_rows: list[int] = field(default_factory=list)
    flattened_headers: list[str] = field(default_factory=list)
    color_counts: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class WorkbookAuditReport:
    file: str
    file_type: str  # xlsx | csv
    sha256: str
    size_bytes: int
    encoding: str | None = None
    delimiter: str | None = None
    detected_locale: str | None = None
    date1904: bool = False
    sheets: list[SheetSummary] = field(default_factory=list)
    findings: list[CellFinding] = field(default_factory=list)
    preview_before: dict[str, list[list[str]]] = field(default_factory=dict)
    preview_after: dict[str, dict[str, Any]] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def corruption_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CORRUPTION)

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.WARNING)

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.INFO)

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "file_type": self.file_type,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "encoding": self.encoding,
            "delimiter": self.delimiter,
            "detected_locale": self.detected_locale,
            "date1904": self.date1904,
            "summary": {
                "corruption": self.corruption_count,
                "warning": self.warning_count,
                "info": self.info_count,
                "total_findings": len(self.findings),
            },
            "sheets": [s.to_dict() for s in self.sheets],
            "findings": [f.to_dict() for f in self.findings],
            "metadata": self.metadata,
        }


@dataclass
class RepairReceipt:
    schema_version: str
    tool: str
    version: str
    timestamp_utc: str
    input_file: str
    input_sha256: str
    input_size_bytes: int
    options: dict[str, Any]
    outputs: list[dict[str, Any]] = field(default_factory=list)
    summary_counts: dict[str, int] = field(default_factory=dict)
    header_merges: list[dict[str, Any]] = field(default_factory=list)
    hidden_rows_skipped: list[dict[str, Any]] = field(default_factory=list)
    hidden_rows_included: list[dict[str, Any]] = field(default_factory=list)
    hidden_columns: list[dict[str, Any]] = field(default_factory=list)
    hidden_sheets: list[str] = field(default_factory=list)
    gene_date_flags: list[dict[str, Any]] = field(default_factory=list)
    formula_mismatches: list[dict[str, Any]] = field(default_factory=list)
    color_labels_extracted: dict[str, Any] = field(default_factory=dict)
    locale_conversions: list[dict[str, Any]] = field(default_factory=list)
    mojibake_repairs: list[dict[str, Any]] = field(default_factory=list)
    sentinel_hits: list[dict[str, Any]] = field(default_factory=list)
    scientific_notation_hits: list[dict[str, Any]] = field(default_factory=list)
    leading_zero_hits: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
