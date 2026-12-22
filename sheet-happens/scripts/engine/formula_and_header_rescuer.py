"""Safe formula drift checker, merged-header flattener, color extractor, and exporter."""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import json
import math
import re
from pathlib import Path
from typing import Any

from .csv_forensics import DEFAULT_SENTINELS, EXCEL_ERRORS, normalize_eu_number, repair_mojibake_cell
from .models import CellFinding, ParsedCell, ParsedSheet, RepairReceipt, Severity
from .xlsx_openxml_inspector import col_index_to_letters, col_letters_to_index

_TOKEN_RE = re.compile(
    r"""
    (?P<SPACE>\s+)
    | (?P<FUNC>[A-Za-z_][A-Za-z0-9_.]*)(?=\s*\()
    | (?P<SHEETREF>(?:'[^']+'|[A-Za-z0-9_]+)!\$?[A-Za-z]+\$?\d+(?::\$?[A-Za-z]+\$?\d+)?)
    | (?P<RANGE>\$?[A-Za-z]+\$?\d+:\$?[A-Za-z]+\$?\d+)
    | (?P<CELL>\$?[A-Za-z]+\$?\d+)
    | (?P<NUM>\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)
    | (?P<OP>[+\-*/(),:])
    """,
    re.VERBOSE,
)

_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _slug(text: str) -> str:
    clean = _SLUG_RE.sub("_", text.strip().lower()).strip("_")
    return clean or "col"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class _FormulaError(Exception):
    pass


class _SafeFormulaEvaluator:
    """Recursive-descent evaluator for SUM/AVERAGE/MIN/MAX/COUNT and +-*/ (no eval!)."""

    def __init__(
        self,
        sheet: ParsedSheet,
        _depth: int = 0,
        workbook_sheets: dict[str, ParsedSheet] | None = None,
        visited: set[tuple[str, int, int]] | None = None,
        _range_budget: list[int] | None = None,
    ) -> None:
        self.sheet = sheet
        self._depth = _depth
        self.workbook_sheets = workbook_sheets or {}
        self.visited = set(visited) if visited is not None else set()
        self.tokens: list[tuple[str, str]] = []
        self.pos = 0
        self._range_budget = _range_budget if _range_budget is not None else [50000]

    def evaluate(self, formula: str) -> float:
        if self._depth > 8:
            raise _FormulaError("formula nesting depth exceeded")
        expr = formula.lstrip("=").strip()
        if len(expr) > 10000:
            raise _FormulaError("formula too large")
        if not expr:
            raise _FormulaError("empty formula")
        self.tokens = []
        idx = 0
        while idx < len(expr):
            m = _TOKEN_RE.match(expr, idx)
            if not m:
                raise _FormulaError(f"unsupported token at {expr[idx:idx+12]!r}")
            idx = m.end()
            kind = m.lastgroup
            if kind == "SPACE" or kind is None:
                continue
            self.tokens.append((kind, m.group()))
        self.pos = 0
        val = self._parse_expr()
        if self.pos != len(self.tokens):
            raise _FormulaError("trailing tokens")
        return val

    def _peek(self) -> tuple[str, str] | None:
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return None

    def _consume(self) -> tuple[str, str]:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def _parse_expr(self) -> float:
        val = self._parse_term()
        while (tok := self._peek()) and tok[0] == "OP" and tok[1] in ("+", "-"):
            op = self._consume()[1]
            rhs = self._parse_term()
            val = val + rhs if op == "+" else val - rhs
        return val

    def _parse_term(self) -> float:
        val = self._parse_unary()
        while (tok := self._peek()) and tok[0] == "OP" and tok[1] in ("*", "/"):
            op = self._consume()[1]
            rhs = self._parse_unary()
            if op == "/":
                if abs(rhs) < 1e-18:
                    raise _FormulaError("division by zero")
                val = val / rhs
            else:
                val = val * rhs
        return val

    def _parse_unary(self) -> float:
        tok = self._peek()
        if tok and tok[0] == "OP" and tok[1] == "+":
            self._consume()
            return self._parse_unary()
        if tok and tok[0] == "OP" and tok[1] == "-":
            self._consume()
            return -self._parse_unary()
        return self._parse_primary()

    def _resolve_sheet(self, s_name: str) -> ParsedSheet:
        clean = s_name.strip("'")
        target = self.workbook_sheets.get(clean.lower())
        if target is None:
            raise _FormulaError(f"unknown/external sheet {s_name}")
        return target

    def _cell_numeric(self, row: int, col: int, target_sheet: ParsedSheet | None = None) -> float | None:
        sh = target_sheet or self.sheet
        node_key = (sh.name.lower(), row, col)
        if node_key in self.visited:
            raise _FormulaError(f"circular reference detected at {sh.name}!{col_index_to_letters(col)}{row}")

        cell = sh.cells.get((row, col))
        if cell is None:
            return None
        if cell.formula:
            try:
                sub_visited = set(self.visited)
                sub_visited.add(node_key)
                sub = _SafeFormulaEvaluator(
                    sh,
                    self._depth + 1,
                    self.workbook_sheets,
                    sub_visited,
                    self._range_budget,
                )
                return sub.evaluate(cell.formula)
            except _FormulaError as err:
                if "circular reference" in str(err) or "nesting depth" in str(err):
                    raise
                pass
        if cell.value is None or isinstance(cell.value, bool):
            return None
        if isinstance(cell.value, (int, float)):
            return float(cell.value)
        if isinstance(cell.value, str):
            if cell.value in EXCEL_ERRORS:
                raise _FormulaError(f"upstream error {cell.value}")
            try:
                return float(cell.value.replace(",", ""))
            except ValueError:
                return None
        return None

    def _expand_range(self, ref_range: str, target_sheet: ParsedSheet | None = None) -> list[float]:
        left, right = ref_range.split(":", 1)
        r1, c1 = self._parse_ref_coords(left)
        r2, c2 = self._parse_ref_coords(right)
        rmin, rmax = min(r1, r2), max(r1, r2)
        cmin, cmax = min(c1, c2), max(c1, c2)
        area = (rmax - rmin + 1) * (cmax - cmin + 1)
        if area > 10000 or area > self._range_budget[0]:
            raise _FormulaError("range too large")
        self._range_budget[0] -= area
        vals: list[float] = []
        for r in range(rmin, rmax + 1):
            for c in range(cmin, cmax + 1):
                v = self._cell_numeric(r, c, target_sheet=target_sheet)
                if v is not None:
                    vals.append(v)
        return vals

    def _eval_sheetref(self, token_val: str) -> list[float]:
        if "!" not in token_val:
            raise _FormulaError(f"bad sheetref {token_val}")
        s_part, ref_part = token_val.split("!", 1)
        sh = self._resolve_sheet(s_part)
        if ":" in ref_part:
            return self._expand_range(ref_part, target_sheet=sh)
        else:
            r, c = self._parse_ref_coords(ref_part)
            val = self._cell_numeric(r, c, target_sheet=sh)
            return [0.0 if val is None else val]

    def _parse_ref_coords(self, ref: str) -> tuple[int, int]:
        m = re.match(r"^\$?([A-Za-z]{1,3})\$?(\d{1,7})$", ref)
        if not m:
            raise _FormulaError(f"bad ref {ref}")
        row = int(m.group(2))
        col = col_letters_to_index(m.group(1))
        if not (1 <= row <= 1048576 and 1 <= col <= 16384):
            raise _FormulaError(f"ref out of bounds {ref}")
        return row, col

    def _parse_arg_values(self) -> list[float]:
        values: list[float] = []
        while True:
            tok = self._peek()
            if tok and tok[0] == "RANGE":
                values.extend(self._expand_range(self._consume()[1]))
            elif tok and tok[0] == "SHEETREF":
                values.extend(self._eval_sheetref(self._consume()[1]))
            else:
                values.append(self._parse_expr())
            nxt = self._peek()
            if nxt and nxt[0] == "OP" and nxt[1] == ",":
                self._consume()
                continue
            break
        return values

    def _parse_primary(self) -> float:
        tok = self._peek()
        if tok is None:
            raise _FormulaError("unexpected end of formula")
        kind, val = tok
        if kind == "NUM":
            self._consume()
            return float(val)
        if kind == "CELL":
            self._consume()
            r, c = self._parse_ref_coords(val)
            num = self._cell_numeric(r, c)
            return 0.0 if num is None else num
        if kind == "SHEETREF":
            self._consume()
            vals = self._eval_sheetref(val)
            return vals[0] if vals else 0.0
        if kind == "OP" and val == "(":
            self._consume()
            inner = self._parse_expr()
            end = self._peek()
            if not end or end[1] != ")":
                raise _FormulaError("missing closing paren")
            self._consume()
            return inner
        if kind == "FUNC":
            fname = self._consume()[1].upper()
            lp = self._peek()
            if not lp or lp[1] != "(":
                raise _FormulaError("expected '(' after function")
            self._consume()
            args: list[float] = []
            if not (self._peek() and self._peek()[1] == ")"):
                args = self._parse_arg_values()
            rp = self._peek()
            if not rp or rp[1] != ")":
                raise _FormulaError("missing ')' after function args")
            self._consume()
            if fname == "SUM":
                return sum(args)
            if fname in ("AVERAGE", "AVG"):
                if not args:
                    raise _FormulaError("empty AVERAGE")
                return sum(args) / len(args)
            if fname == "MIN":
                return min(args) if args else 0.0
            if fname == "MAX":
                return max(args) if args else 0.0
            if fname == "COUNT":
                return float(len(args))
            if fname == "PRODUCT":
                prod = 1.0
                for a in args:
                    prod *= a
                return prod
            if fname == "ABS" and len(args) == 1:
                return abs(args[0])
            if fname == "ROUND" and len(args) in (1, 2):
                digits = int(args[1]) if len(args) == 2 else 0
                return round(args[0], digits)
            raise _FormulaError(f"unsupported function {fname}")
        raise _FormulaError(f"unexpected token {kind}:{val}")


def detect_and_flatten_headers(
    sheet: ParsedSheet,
    override_header_rows: int | None = None,
) -> tuple[list[int], list[str], list[dict[str, Any]]]:
    """Detect merged multi-row headers and flatten into deterministic snake_case names."""
    if sheet.max_row == 0 or sheet.max_col == 0:
        return [], [], []

    header_row_count = 1
    if override_header_rows and override_header_rows >= 1:
        header_row_count = min(override_header_rows, sheet.max_row)
    else:
        top_merges = [m for m in sheet.merges if m.min_row <= 2]
        if top_merges:
            max_m_row = max(m.max_row for m in top_merges)
            # If row 1 has horizontal merges, row 2 is usually the sub-header
            candidate_depth = max_m_row + (1 if max_m_row < sheet.max_row and any(m.max_col > m.min_col for m in top_merges) else 0)
            # Verify candidate_depth row is mostly non-numeric text
            check_row = sheet.rows.get(candidate_depth, {})
            non_empty = [c for c in check_row.values() if c.value not in (None, "")]
            text_cells = [c for c in non_empty if isinstance(c.value, str) and not c.is_date_fmt]
            if non_empty and len(text_cells) >= max(1, int(0.7 * len(non_empty))):
                header_row_count = min(candidate_depth, 4)
            else:
                header_row_count = min(max_m_row, 4)

    header_rows = list(range(1, header_row_count + 1))
    grid: dict[tuple[int, int], str] = {}

    for r in header_rows:
        for c in range(1, sheet.max_col + 1):
            cell = sheet.cells.get((r, c))
            if cell is not None and cell.value not in (None, ""):
                grid[(r, c)] = str(cell.value).strip()

    merge_records: list[dict[str, Any]] = []
    for m in sheet.merges:
        if m.min_row <= header_row_count:
            anchor = grid.get((m.min_row, m.min_col), "")
            for r in range(m.min_row, min(m.max_row, header_row_count) + 1):
                for c in range(m.min_col, m.max_col + 1):
                    if anchor:
                        grid[(r, c)] = anchor
            merge_records.append(
                {
                    "sheet": sheet.name,
                    "range": m.ref,
                    "anchor_label": anchor,
                    "spanned_cols": [col_index_to_letters(c) for c in range(m.min_col, m.max_col + 1)],
                }
            )

    raw_names: list[str] = []
    seen: dict[str, int] = {}
    for c in range(1, sheet.max_col + 1):
        parts: list[str] = []
        for r in header_rows:
            val = grid.get((r, c), "").strip()
            if val and (not parts or parts[-1].lower() != val.lower()):
                parts.append(_slug(val))
        base = "__".join(parts) if parts else f"col_{c}"
        count = seen.get(base, 0) + 1
        seen[base] = count
        raw_names.append(base if count == 1 else f"{base}_{count}")

    return header_rows, raw_names, merge_records


def audit_formulas_and_colors(
    file_label: str,
    sheet: ParsedSheet,
    header_depth: int,
    workbook_sheets: dict[str, ParsedSheet] | list[ParsedSheet] | None = None,
) -> tuple[list[CellFinding], dict[str, int]]:
    """Audit formula cache drift and color-only cell fills."""
    findings: list[CellFinding] = []
    color_counts: dict[str, int] = {}

    wb_map: dict[str, ParsedSheet] = {}
    if isinstance(workbook_sheets, list):
        wb_map = {s.name.lower(): s for s in workbook_sheets}
    elif isinstance(workbook_sheets, dict):
        wb_map = {str(k).lower(): v for k, v in workbook_sheets.items()}

    for r_idx in sorted(sheet.rows):
        row_cells = sheet.rows[r_idx]
        for c_idx in sorted(row_cells):
            cell = row_cells[c_idx]

            # 1) Formula cache drift check (skip error cached values already flagged)
            if cell.formula and cell.raw_type != "e" and cell.cached_value not in (None, ""):
                try:
                    cached_num = float(cell.cached_value)
                except ValueError:
                    cached_num = math.nan
                if not math.isnan(cached_num):
                    try:
                        evaluator = _SafeFormulaEvaluator(sheet, workbook_sheets=wb_map)
                        expected = evaluator.evaluate(cell.formula)
                        tol = max(1e-6, 1e-6 * abs(expected))
                        if abs(expected - cached_num) > tol:
                            findings.append(
                                CellFinding(
                                    file=file_label,
                                    sheet=sheet.name,
                                    cell=cell.ref,
                                    row=cell.row,
                                    col=cell.col,
                                    code="STALE_FORMULA_CACHE",
                                    severity=Severity.CORRUPTION,
                                    message=(
                                        f"Formula '={cell.formula}' recomputes to {expected:g}, "
                                        f"but cached XML <v> stores {cached_num:g} (drift {cached_num - expected:+g}). "
                                        "Headless readers see the stale lie."
                                    ),
                                    raw_value=cached_num,
                                    suggested_fix="Recalculate workbook in Excel/LibreOffice or use recomputed value on export.",
                                    details={
                                        "formula": cell.formula,
                                        "cached_value": cached_num,
                                        "recomputed_value": round(expected, 8),
                                        "drift": round(cached_num - expected, 8),
                                    },
                                )
                            )
                    except _FormulaError:
                        pass

            # 2) Color-only status encoding in data rows
            if r_idx > header_depth and cell.fill_hex and cell.fill_name:
                # Ignore uniform header colors; count data cell fills
                key = f"{cell.fill_name} ({cell.fill_hex})"
                color_counts[key] = color_counts.get(key, 0) + 1
                findings.append(
                    CellFinding(
                        file=file_label,
                        sheet=sheet.name,
                        cell=cell.ref,
                        row=cell.row,
                        col=cell.col,
                        code="COLOR_ONLY_ENCODING",
                        severity=Severity.WARNING,
                        message=(
                            f"Data cell {cell.ref} carries a {cell.fill_name} fill ({cell.fill_hex}). "
                            "Color vanishes in CSV exports and pandas.read_excel()."
                        ),
                        raw_value=cell.value,
                        suggested_fix="Re-run with --extract-color-labels to persist fill colors into _cell_highlight_color.",
                        details={
                            "fill_hex": cell.fill_hex,
                            "fill_name": cell.fill_name,
                            "source": getattr(cell, "fill_source", "static"),
                        },
                    )
                )

    return findings, color_counts


def build_clean_xlsx_table(
    sheet: ParsedSheet,
    headers: list[str],
    header_rows: list[int],
    include_hidden: bool = False,
    extract_color_labels: bool = False,
    color_label_map: dict[str, str] | None = None,
) -> tuple[list[str], list[list[str]], dict[str, Any]]:
    """Build normalized rows from a ParsedSheet plus receipt accounting."""
    out_headers = list(headers)
    if include_hidden:
        out_headers.append("_row_hidden")
    if extract_color_labels:
        out_headers.append("_cell_highlight_color")
        if color_label_map:
            out_headers.append("_color_label")

    header_max = max(header_rows) if header_rows else 0
    clean_rows: list[list[str]] = []
    skipped_hidden: list[dict[str, Any]] = []
    included_hidden: list[dict[str, Any]] = []
    color_extracted: dict[str, int] = {}

    for r_idx in sorted(sheet.rows):
        if r_idx <= header_max:
            continue
        row_cells = sheet.rows[r_idx]
        # Skip fully empty rows
        if not any(c.value not in (None, "") for c in row_cells.values()):
            continue
        is_hidden = r_idx in sheet.hidden_rows
        if is_hidden and not include_hidden:
            first_val = next((str(c.value) for c in row_cells.values() if c.value not in (None, "")), "")
            skipped_hidden.append({"sheet": sheet.name, "row": r_idx, "sample": first_val[:60]})
            continue
        if is_hidden and include_hidden:
            included_hidden.append({"sheet": sheet.name, "row": r_idx})

        out_row: list[str] = []
        row_colors: list[str] = []
        row_labels: list[str] = []
        for c_idx in range(1, len(headers) + 1):
            cell = row_cells.get(c_idx)
            if cell is None:
                out_row.append("")
                continue
            if cell.fill_hex and cell.fill_name:
                tag = f"{cell.fill_name}:{cell.fill_hex}"
                if tag not in row_colors:
                    row_colors.append(tag)
                color_extracted[tag] = color_extracted.get(tag, 0) + 1
                if color_label_map:
                    mapped = color_label_map.get(cell.fill_hex.upper()) or color_label_map.get(cell.fill_name.lower())
                    if mapped and mapped not in row_labels:
                        row_labels.append(mapped)

            # Use recomputed formula value when safe and valid
            val_str = ""
            if cell.formula and cell.raw_type != "e":
                try:
                    ev = _SafeFormulaEvaluator(sheet).evaluate(cell.formula)
                    val_str = str(int(ev)) if ev.is_integer() else f"{ev:.6g}"
                except _FormulaError:
                    val_str = "" if cell.value is None else str(cell.value)
            elif cell.is_date_fmt and cell.date_iso:
                val_str = cell.date_iso
            elif cell.value is None:
                val_str = ""
            elif isinstance(cell.value, bool):
                val_str = "true" if cell.value else "false"
            else:
                val_str = str(cell.value)
            out_row.append(val_str)

        if include_hidden:
            out_row.append("true" if is_hidden else "false")
        if extract_color_labels:
            out_row.append(";".join(row_colors))
            if color_label_map:
                out_row.append(";".join(row_labels))
        clean_rows.append(out_row)

    meta = {
        "skipped_hidden": skipped_hidden,
        "included_hidden": included_hidden,
        "color_extracted": color_extracted,
    }
    return out_headers, clean_rows, meta


def build_clean_csv_table(
    rows: list[list[str]],
    detected_locale: str,
    extra_sentinels: list[str] | None = None,
) -> tuple[list[str], list[list[str]], dict[str, Any]]:
    if not rows:
        return [], [], {"mojibake_repairs": [], "locale_conversions": [], "sentinel_hits": []}

    sentinels = set(DEFAULT_SENTINELS)
    if extra_sentinels:
        sentinels.update(extra_sentinels)

    headers = [_slug(h) for h in rows[0]]
    clean_rows: list[list[str]] = []
    mojibake_repairs: list[dict[str, Any]] = []
    locale_conversions: list[dict[str, Any]] = []
    sentinel_hits: list[dict[str, Any]] = []

    for r_idx, row in enumerate(rows[1:], start=2):
        padded = list(row) + [""] * max(0, len(headers) - len(row))
        padded = padded[: len(headers)]
        out_row: list[str] = []
        for c_idx, cell in enumerate(padded, start=1):
            repaired, was_repaired = repair_mojibake_cell(cell)
            if was_repaired:
                mojibake_repairs.append({"row": r_idx, "col": c_idx, "before": cell, "after": repaired})
                cell = repaired
            stripped = cell.strip()
            if stripped in EXCEL_ERRORS or stripped in sentinels:
                sentinel_hits.append({"row": r_idx, "col": c_idx, "raw": stripped, "replaced_with": ""})
                out_row.append("")
                continue
            if detected_locale == "eu":
                conv, changed = normalize_eu_number(stripped)
                if changed:
                    locale_conversions.append({"row": r_idx, "col": c_idx, "before": stripped, "after": conv})
                    out_row.append(conv)
                    continue
            out_row.append(cell)
        clean_rows.append(out_row)

    return headers, clean_rows, {
        "mojibake_repairs": mojibake_repairs,
        "locale_conversions": locale_conversions,
        "sentinel_hits": sentinel_hits,
    }


def write_clean_exports(
    export_dir: Path,
    stem: str,
    headers: list[str],
    clean_rows: list[list[str]],
) -> list[dict[str, Any]]:
    export_dir.mkdir(parents=True, exist_ok=True)
    csv_path = export_dir / f"{stem}_clean.csv"
    jsonl_path = export_dir / f"{stem}_clean.jsonl"

    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(headers)
        writer.writerows(clean_rows)

    with jsonl_path.open("w", encoding="utf-8", newline="\n") as fh:
        for row in clean_rows:
            obj = dict(zip(headers, row))
            fh.write(json.dumps(obj, ensure_ascii=False) + "\n")

    return [
        {
            "format": "csv",
            "path": str(csv_path),
            "sha256": sha256_file(csv_path),
            "rows": len(clean_rows),
            "columns": len(headers),
        },
        {
            "format": "jsonl",
            "path": str(jsonl_path),
            "sha256": sha256_file(jsonl_path),
            "rows": len(clean_rows),
            "columns": len(headers),
        },
    ]


def write_receipt(path: Path, receipt: RepairReceipt) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(receipt.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
