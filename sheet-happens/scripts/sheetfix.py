#!/usr/bin/env python3
"""Sheet Happens (`sheetfix`) — pure-stdlib OpenXML & CSV forensic auditor."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

# Support direct script execution and editable package import
_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from engine import __version__
from engine.csv_forensics import inspect_csv_file
from engine.formula_and_header_rescuer import (
    audit_formulas_and_colors,
    build_clean_csv_table,
    build_clean_xlsx_table,
    detect_and_flatten_headers,
    sha256_file,
    utc_now_iso,
    write_clean_exports,
    write_receipt,
)
from engine.gene_and_id_coroner import (
    load_hgnc_date_map,
    scan_csv_genes_and_ids,
    scan_xlsx_genes_and_ids,
)
from engine.html_dossier import render_html_dossier
from engine.models import (
    CellFinding,
    RepairReceipt,
    Severity,
    SheetSummary,
    WorkbookAuditReport,
)
from engine.ods_inspector import inspect_ods_file
from engine.xlsx_openxml_inspector import col_index_to_letters, inspect_xlsx_workbook


def _load_config(path: str | None) -> dict[str, Any]:
    if not path:
        return {}
    cfg_path = Path(path)
    if not cfg_path.is_file():
        raise FileNotFoundError(f"Config file not found: {cfg_path}")
    return json.loads(cfg_path.read_text(encoding="utf-8"))


def _expand_inputs(paths: list[str]) -> list[Path]:
    found: list[Path] = []
    for item in paths:
        p = Path(item)
        if p.is_dir():
            for child in sorted(p.iterdir()):
                if child.is_file() and child.suffix.lower() in (".xlsx", ".xlsm", ".csv", ".tsv", ".ods"):
                    found.append(child)
        elif p.is_file():
            found.append(p)
        else:
            raise FileNotFoundError(f"Input path does not exist: {p}")
    return found


def _build_before_preview_xlsx(sheet: Any, max_rows: int = 12) -> list[list[str]]:
    out: list[list[str]] = []
    for r_idx in sorted(sheet.rows)[:max_rows]:
        row_cells = sheet.rows[r_idx]
        line: list[str] = []
        for c_idx in range(1, sheet.max_col + 1):
            c = row_cells.get(c_idx)
            if c is None:
                line.append("")
            elif c.is_date_fmt and c.date_iso:
                line.append(f"{c.date_iso} [serial {c.cached_value}]")
            elif c.formula:
                line.append(f"={c.formula} [cached {c.cached_value}]")
            else:
                line.append("" if c.value is None else str(c.value))
        out.append(line)
    return out


def audit_file(
    path: Path,
    args: argparse.Namespace,
    cfg: dict[str, Any],
    hgnc_map: dict[tuple[int, int], list[dict[str, str]]],
) -> tuple[WorkbookAuditReport, RepairReceipt]:
    ext = path.suffix.lower()
    digest = sha256_file(path)
    size = path.stat().st_size
    extra_sentinels = cfg.get("extra_sentinels", [])
    color_label_map_raw = cfg.get("color_labels", {})
    color_label_map = {str(k).upper() if str(k).startswith("#") else str(k).lower(): str(v) for k, v in color_label_map_raw.items()}
    override_hdr = cfg.get("header_rows")

    options_used = {
        "sheet": args.sheet,
        "include_hidden": bool(args.include_hidden),
        "extract_color_labels": bool(args.extract_color_labels),
        "locale": args.locale,
        "dry_run": bool(args.dry_run),
    }

    receipt = RepairReceipt(
        schema_version="1.0",
        tool="sheet-happens",
        version=__version__,
        timestamp_utc=utc_now_iso(),
        input_file=str(path),
        input_sha256=digest,
        input_size_bytes=size,
        options=options_used,
    )

    if ext in (".xlsx", ".xlsm"):
        sheets, date1904, findings = inspect_xlsx_workbook(path, sheet_filter=args.sheet)
        summaries: list[SheetSummary] = []
        preview_before: dict[str, list[list[str]]] = {}
        preview_after: dict[str, dict[str, Any]] = {}

        for sh in sheets:
            if sh.state in ("hidden", "veryHidden"):
                receipt.hidden_sheets.append(sh.name)
            header_rows, flat_headers, merge_records = detect_and_flatten_headers(sh, override_header_rows=override_hdr)
            header_depth = max(header_rows) if header_rows else 0
            receipt.header_merges.extend(merge_records)

            if sh.hidden_cols:
                receipt.hidden_columns.append(
                    {"sheet": sh.name, "cols": [col_index_to_letters(c) for c in sh.hidden_cols]}
                )

            g_findings = scan_xlsx_genes_and_ids(str(path), sh, flat_headers, header_depth, hgnc_map)
            fc_findings, color_counts = audit_formulas_and_colors(str(path), sh, header_depth, workbook_sheets=sheets)
            sh_findings = g_findings + fc_findings
            findings.extend(sh_findings)

            c_cnt = sum(1 for f in sh_findings if f.severity == Severity.CORRUPTION)
            w_cnt = sum(1 for f in sh_findings if f.severity == Severity.WARNING)
            i_cnt = sum(1 for f in sh_findings if f.severity == Severity.INFO)

            summaries.append(
                SheetSummary(
                    name=sh.name,
                    state=sh.state,
                    rows=sh.max_row,
                    cols=sh.max_col,
                    hidden_rows=len(sh.hidden_rows),
                    hidden_cols=len(sh.hidden_cols),
                    merged_ranges=len(sh.merges),
                    corruption_count=c_cnt,
                    warning_count=w_cnt,
                    info_count=i_cnt,
                    header_rows=header_rows,
                    flattened_headers=flat_headers,
                    color_counts=color_counts,
                )
            )

            out_headers, clean_rows, export_meta = build_clean_xlsx_table(
                sheet=sh,
                headers=flat_headers,
                header_rows=header_rows,
                include_hidden=bool(args.include_hidden),
                extract_color_labels=bool(args.extract_color_labels),
                color_label_map=color_label_map or None,
            )
            receipt.hidden_rows_skipped.extend(export_meta["skipped_hidden"])
            receipt.hidden_rows_included.extend(export_meta["included_hidden"])
            for ck, cv in export_meta["color_extracted"].items():
                receipt.color_labels_extracted[ck] = receipt.color_labels_extracted.get(ck, 0) + cv

            preview_before[sh.name] = _build_before_preview_xlsx(sh)
            preview_after[sh.name] = {"headers": out_headers, "rows": clean_rows[:12]}

            if args.export_clean and not args.dry_run and sh.state == "visible":
                stem = f"{path.stem}__{sh.name.lower().replace(' ', '_')}"
                if len(sheets) == 1 or args.sheet is not None:
                    stem = path.stem
                written = write_clean_exports(Path(args.export_clean), stem, out_headers, clean_rows)
                receipt.outputs.extend(written)

        report = WorkbookAuditReport(
            file=str(path),
            file_type="xlsx",
            sha256=digest,
            size_bytes=size,
            date1904=date1904,
            sheets=summaries,
            findings=findings,
            preview_before=preview_before,
            preview_after=preview_after,
            metadata={"sheet_count": len(sheets)},
        )
    elif ext in (".csv", ".tsv"):
        rows, meta, findings = inspect_csv_file(
            path, locale_mode=args.locale, extra_sentinels=extra_sentinels
        )
        g_findings = scan_csv_genes_and_ids(str(path), path.stem, rows, hgnc_map)
        findings.extend(g_findings)

        out_headers, clean_rows, export_meta = build_clean_csv_table(
            rows,
            detected_locale=meta.get("locale", "us"),
            extra_sentinels=extra_sentinels,
        )
        receipt.mojibake_repairs.extend(export_meta["mojibake_repairs"])
        receipt.locale_conversions.extend(export_meta["locale_conversions"])
        receipt.sentinel_hits.extend(export_meta["sentinel_hits"])

        summary = SheetSummary(
            name=path.stem,
            state="visible",
            rows=len(rows),
            cols=len(rows[0]) if rows else 0,
            hidden_rows=0,
            hidden_cols=0,
            merged_ranges=0,
            corruption_count=sum(1 for f in findings if f.severity == Severity.CORRUPTION),
            warning_count=sum(1 for f in findings if f.severity == Severity.WARNING),
            info_count=sum(1 for f in findings if f.severity == Severity.INFO),
            header_rows=[1] if rows else [],
            flattened_headers=out_headers,
        )

        if args.export_clean and not args.dry_run:
            written = write_clean_exports(Path(args.export_clean), path.stem, out_headers, clean_rows)
            receipt.outputs.extend(written)

        report = WorkbookAuditReport(
            file=str(path),
            file_type="csv",
            sha256=digest,
            size_bytes=size,
            encoding=meta.get("encoding"),
            delimiter=meta.get("delimiter"),
            detected_locale=meta.get("locale"),
            sheets=[summary],
            findings=findings,
            preview_before={path.stem: rows[:12]},
            preview_after={path.stem: {"headers": out_headers, "rows": clean_rows[:12]}},
            metadata=meta,
        )
    elif ext == ".ods":
        sheets = inspect_ods_file(path)
        summaries: list[SheetSummary] = []
        preview_before: dict[str, list[list[str]]] = {}
        preview_after: dict[str, dict[str, Any]] = {}
        findings: list[CellFinding] = []

        for sh in sheets:
            header_rows, flat_headers, merge_records = detect_and_flatten_headers(sh, override_header_rows=override_hdr)
            header_depth = max(header_rows) if header_rows else 0
            g_findings = scan_xlsx_genes_and_ids(str(path), sh, flat_headers, header_depth, hgnc_map)
            fc_findings, color_counts = audit_formulas_and_colors(str(path), sh, header_depth, workbook_sheets=sheets)
            sh_findings = g_findings + fc_findings
            findings.extend(sh_findings)

            c_c = sum(1 for f in sh_findings if f.severity == Severity.CORRUPTION)
            w_c = sum(1 for f in sh_findings if f.severity == Severity.WARNING)
            i_c = sum(1 for f in sh_findings if f.severity == Severity.INFO)

            summaries.append(
                SheetSummary(
                    name=sh.name,
                    state=sh.state,
                    rows=sh.max_row,
                    cols=sh.max_col,
                    hidden_rows=len(sh.hidden_rows),
                    hidden_cols=len(sh.hidden_cols),
                    merged_ranges=len(sh.merges),
                    corruption_count=c_c,
                    warning_count=w_c,
                    info_count=i_c,
                    header_rows=header_rows,
                    flattened_headers=flat_headers,
                    color_counts=color_counts,
                )
            )

        report = WorkbookAuditReport(
            file=str(path),
            file_type="ods",
            sha256=digest,
            size_bytes=size,
            sheets=summaries,
            findings=findings,
            preview_before=preview_before,
            preview_after=preview_after,
        )

    for f in report.findings:
        if f.code in ("GENE_DATE_COERCION", "DATE_IN_GENE_COLUMN"):
            receipt.gene_date_flags.append({"sheet": f.sheet, "cell": f.cell, "code": f.code, "details": f.details})
        elif f.code == "STALE_FORMULA_CACHE":
            receipt.formula_mismatches.append({"sheet": f.sheet, "cell": f.cell, "details": f.details})
        elif f.code in ("SCI_NOTATION_ID_LOSS", "FLOAT_PRECISION_ID_LOSS"):
            receipt.scientific_notation_hits.append({"sheet": f.sheet, "cell": f.cell, "raw": f.raw_value})
        elif f.code == "LEADING_ZERO_STRIPPED":
            receipt.leading_zero_hits.append({"sheet": f.sheet, "cell": f.cell, "raw": f.raw_value})

    receipt.summary_counts = {
        "corruption": report.corruption_count,
        "warning": report.warning_count,
        "info": report.info_count,
        "total": len(report.findings),
    }
    return report, receipt


def format_text(reports: list[WorkbookAuditReport], verbose: bool = False, dry_run: bool = False) -> str:
    lines: list[str] = []
    mode_tag = " [DRY RUN — no files written]" if dry_run else ""
    lines.append(f"Sheet Happens v{__version__} | Spreadsheet Forensic Coroner{mode_tag}")
    lines.append("=" * 68)
    for rep in reports:
        fname = Path(rep.file).name
        lines.append(
            f"\nFile: {fname} ({rep.file_type.upper()}, sha256={rep.sha256[:12]}...) "
            f"| CORRUPTION: {rep.corruption_count}  WARNING: {rep.warning_count}  INFO: {rep.info_count}"
        )
        if rep.detected_locale:
            lines.append(f"  Encoding: {rep.encoding} | Delimiter: {rep.delimiter!r} | Locale: {rep.detected_locale}")
        for sh in rep.sheets:
            hdr_preview = ", ".join(sh.flattened_headers[:6])
            if len(sh.flattened_headers) > 6:
                hdr_preview += ", ..."
            lines.append(
                f"  Sheet '{sh.name}' [{sh.state}]: {sh.rows}x{sh.cols}, "
                f"hidden_rows={sh.hidden_rows}, hidden_cols={sh.hidden_cols}, merges={sh.merged_ranges}"
            )
            if verbose and hdr_preview:
                lines.append(f"    Flattened headers: {hdr_preview}")
        if not rep.findings:
            lines.append("  [OK] Zero crimes detected. Your spreadsheet survived Excel.")
        for f in rep.findings:
            lines.append(f"  [{f.severity.value:<10}] {f.code:<24} {f.sheet}!{f.cell}: {f.message}")
            if verbose and f.suggested_fix:
                lines.append(f"               Fix: {f.suggested_fix}")
    total_c = sum(r.corruption_count for r in reports)
    total_w = sum(r.warning_count for r in reports)
    lines.append("\n" + "-" * 68)
    lines.append(f"Verdict: {len(reports)} file(s) audited | {total_c} corruption | {total_w} warning(s).")
    if total_c > 0:
        lines.append("Excel leaves fingerprints. Hand over the CSV receipt before plotting.")
    return "\n".join(lines) + "\n"


def format_markdown(reports: list[WorkbookAuditReport]) -> str:
    lines: list[str] = ["# Sheet Happens Forensic Report", ""]
    for rep in reports:
        lines.append(f"## `{Path(rep.file).name}`")
        lines.append(
            f"- SHA-256: `{rep.sha256}`\n"
            f"- Findings: **{rep.corruption_count}** corruption, **{rep.warning_count}** warning, **{rep.info_count}** info\n"
        )
        if rep.findings:
            lines.append("| Severity | Code | Location | Detail | Fix |")
            lines.append("| --- | --- | --- | --- | --- |")
            for f in rep.findings:
                msg = f.message.replace("|", "\\|")
                fix = (f.suggested_fix or "-").replace("|", "\\|")
                lines.append(f"| {f.severity.value} | `{f.code}` | `{f.sheet}!{f.cell}` | {msg} | {fix} |")
        else:
            lines.append("Zero findings.")
        lines.append("")
    return "\n".join(lines)


def format_sarif(reports: list[WorkbookAuditReport]) -> str:
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    level_map = {
        Severity.CORRUPTION: "error",
        Severity.WARNING: "warning",
        Severity.INFO: "note",
    }

    for rep in reports:
        file_uri = Path(rep.file).as_posix()
        for f in rep.findings:
            if f.code not in rules_map:
                rules_map[f.code] = {
                    "id": f.code,
                    "shortDescription": {"text": f"Sheet Happens rule {f.code}"},
                    "fullDescription": {"text": f.message},
                }

            level = level_map.get(f.severity, "warning")
            res_obj: dict[str, Any] = {
                "ruleId": f.code,
                "level": level,
                "message": {"text": f"{f.sheet}!{f.cell}: {f.message}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": file_uri},
                            "region": {
                                "startLine": max(1, f.row),
                                "startColumn": max(1, f.col),
                            },
                        }
                    }
                ],
            }
            results.append(res_obj)

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "sheet-happens",
                        "version": __version__,
                        "informationUri": "https://github.com/himanshu5trpth/sheet-happens",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"


def _diff_display_value(cell: Any) -> Any:
    if cell is None:
        return None
    value = getattr(cell, "value", cell)
    formula = getattr(cell, "formula", None)
    date_iso = getattr(cell, "date_iso", None)
    if formula:
        cached = getattr(cell, "cached_value", None)
        return f"={formula}" + (f" [cached {cached}]" if cached is not None else "")
    if date_iso:
        return date_iso
    return value


def _table_from_rows(rows: list[list[Any]]) -> dict[str, Any]:
    if not rows:
        return {"headers": [], "records": []}
    width = max(len(row) for row in rows)
    headers = [
        str(rows[0][idx]).strip() if idx < len(rows[0]) and rows[0][idx] is not None and str(rows[0][idx]).strip()
        else col_index_to_letters(idx + 1)
        for idx in range(width)
    ]
    records: list[dict[str, Any]] = []
    for row_number, row in enumerate(rows[1:], start=2):
        values = {
            headers[idx]: row[idx] if idx < len(row) else None
            for idx in range(width)
        }
        if any(value is not None and value != "" for value in values.values()):
            records.append({"row": row_number, "values": values})
    return {"headers": headers, "records": records}


def _load_diff_tables(path: Path, args: argparse.Namespace) -> dict[str, dict[str, Any]]:
    ext = path.suffix.lower()
    if ext in (".csv", ".tsv"):
        rows, _meta, _findings = inspect_csv_file(path, locale_mode=getattr(args, "locale", "auto"))
        return {path.stem: _table_from_rows(rows)}
    if ext in (".xlsx", ".xlsm"):
        sheets, _date1904, _findings = inspect_xlsx_workbook(
            path, sheet_filter=getattr(args, "sheet", None)
        )
    elif ext == ".ods":
        sheets = inspect_ods_file(path)
    else:
        raise ValueError(f"Diff is not supported for {ext or 'files without an extension'}")

    tables: dict[str, dict[str, Any]] = {}
    for sheet in sheets:
        rows: list[list[Any]] = []
        for row_idx in sorted(sheet.rows):
            while len(rows) < row_idx:
                rows.append([])
            row_cells = sheet.rows[row_idx]
            width = max(row_cells, default=0)
            rows[row_idx - 1] = [
                _diff_display_value(row_cells.get(col_idx))
                for col_idx in range(1, width + 1)
            ]
        tables[sheet.name] = _table_from_rows(rows)
    return tables


def _find_key_header(headers: list[str], key_col: str) -> str | None:
    wanted = key_col.strip().casefold()
    return next((header for header in headers if header.strip().casefold() == wanted), None)


def _record_identity(
    record: dict[str, Any],
    key_header: str | None,
    seen: dict[str, int],
) -> tuple[str, Any]:
    if key_header is None:
        return f"row:{record['row']}", record["row"]
    key_value = record["values"].get(key_header)
    base = json.dumps(key_value, ensure_ascii=False, sort_keys=True, default=str)
    seen[base] = seen.get(base, 0) + 1
    identity = base if seen[base] == 1 else f"{base}#{seen[base]}"
    return identity, key_value


def _content_diff(
    old_tables: dict[str, dict[str, Any]],
    new_tables: dict[str, dict[str, Any]],
    key_col: str | None,
) -> dict[str, Any]:
    max_entries = 1000
    added_rows: list[dict[str, Any]] = []
    removed_rows: list[dict[str, Any]] = []
    changed_rows: list[dict[str, Any]] = []
    added_count = 0
    removed_count = 0
    changed_count = 0
    changed_cells = 0

    if len(old_tables) == 1 and len(new_tables) == 1:
        sheet_pairs = [(next(iter(old_tables)), next(iter(new_tables)))]
    else:
        sheet_pairs = [
            (sheet_name, sheet_name)
            for sheet_name in sorted(set(old_tables) | set(new_tables))
        ]
    for old_sheet_name, new_sheet_name in sheet_pairs:
        sheet_name = new_sheet_name
        old_table = old_tables.get(old_sheet_name, {"headers": [], "records": []})
        new_table = new_tables.get(new_sheet_name, {"headers": [], "records": []})
        old_key = _find_key_header(old_table["headers"], key_col) if key_col else None
        new_key = _find_key_header(new_table["headers"], key_col) if key_col else None
        if key_col and old_sheet_name in old_tables and new_sheet_name in new_tables and (old_key is None or new_key is None):
            available = ", ".join(old_table["headers"] + [h for h in new_table["headers"] if h not in old_table["headers"]])
            raise ValueError(f"Key column {key_col!r} was not found in sheet {sheet_name!r}. Available headers: {available}")

        old_seen: dict[str, int] = {}
        new_seen: dict[str, int] = {}
        old_records = {
            identity: (key_value, record)
            for record in old_table["records"]
            for identity, key_value in [_record_identity(record, old_key, old_seen)]
        }
        new_records = {
            identity: (key_value, record)
            for record in new_table["records"]
            for identity, key_value in [_record_identity(record, new_key, new_seen)]
        }
        headers = list(old_table["headers"])
        headers.extend(header for header in new_table["headers"] if header not in headers)

        for identity in sorted(set(new_records) - set(old_records)):
            added_count += 1
            if len(added_rows) < max_entries:
                key_value, record = new_records[identity]
                added_rows.append(
                    {"sheet": sheet_name, "key": key_value, "row": record["row"], "values": record["values"]}
                )
        for identity in sorted(set(old_records) - set(new_records)):
            removed_count += 1
            if len(removed_rows) < max_entries:
                key_value, record = old_records[identity]
                removed_rows.append(
                    {"sheet": sheet_name, "key": key_value, "row": record["row"], "values": record["values"]}
                )
        for identity in sorted(set(old_records) & set(new_records)):
            key_value, old_record = old_records[identity]
            _new_key_value, new_record = new_records[identity]
            changes = []
            for header in headers:
                old_value = old_record["values"].get(header)
                new_value = new_record["values"].get(header)
                if old_value != new_value:
                    changes.append({"column": header, "old": old_value, "new": new_value})
            if changes:
                changed_count += 1
                changed_cells += len(changes)
                if len(changed_rows) < max_entries:
                    changed_rows.append(
                        {
                            "sheet": sheet_name,
                            "key": key_value,
                            "old_row": old_record["row"],
                            "new_row": new_record["row"],
                            "changes": changes,
                        }
                    )

    return {
        "key_col": key_col,
        "added_rows_count": added_count,
        "removed_rows_count": removed_count,
        "changed_rows_count": changed_count,
        "changed_cells_count": changed_cells,
        "added_rows": added_rows,
        "removed_rows": removed_rows,
        "changed_rows": changed_rows,
        "truncated": added_count > len(added_rows) or removed_count > len(removed_rows) or changed_count > len(changed_rows),
    }


def diff_workbooks(
    old_path: Path,
    new_path: Path,
    args: argparse.Namespace,
    cfg: dict[str, Any],
    hgnc_map: dict[tuple[int, int], list[dict[str, str]]],
) -> dict[str, Any]:
    old_rep, _ = audit_file(old_path, args, cfg, hgnc_map)
    new_rep, _ = audit_file(new_path, args, cfg, hgnc_map)
    content = _content_diff(
        _load_diff_tables(old_path, args),
        _load_diff_tables(new_path, args),
        getattr(args, "key_col", None),
    )

    def finding_key(finding: CellFinding) -> tuple[str, str, str, str]:
        return finding.sheet, finding.cell, finding.code, finding.message

    old_findings = {finding_key(f): f for f in old_rep.findings}
    new_findings = {finding_key(f): f for f in new_rep.findings}
    added_findings = [f.to_dict() for k, f in new_findings.items() if k not in old_findings]
    removed_findings = [f.to_dict() for k, f in old_findings.items() if k not in new_findings]
    new_coercions = [f for f in added_findings if f["code"] == "GENE_DATE_COERCION"]
    changed_formulas = [f for f in added_findings if f["code"] == "STALE_FORMULA_CACHE"]
    content_changed = bool(
        content["added_rows_count"]
        or content["removed_rows_count"]
        or content["changed_rows_count"]
    )
    is_unchanged = not content_changed and not added_findings and not removed_findings

    return {
        "old_file": str(old_path),
        "new_file": str(new_path),
        "unchanged": is_unchanged,
        "content": content,
        "added_rows_count": content["added_rows_count"],
        "removed_rows_count": content["removed_rows_count"],
        "changed_rows_count": content["changed_rows_count"],
        "changed_cells_count": content["changed_cells_count"],
        "added_rows": content["added_rows"],
        "removed_rows": content["removed_rows"],
        "changed_rows": content["changed_rows"],
        "added_findings_count": len(added_findings),
        "removed_findings_count": len(removed_findings),
        "newly_introduced_coercions": len(new_coercions),
        "changed_formula_caches": len(changed_formulas),
        "added_findings": added_findings,
        "removed_findings": removed_findings,
    }


def _diff_value_text(value: Any) -> str:
    if value is None:
        return "(blank)"
    return str(value).replace("|", "\\|").replace("\n", " ")


def format_diff_text(diff: dict[str, Any]) -> str:
    lines = [
        "Sheet Happens Workbook Diff Report",
        "=" * 40,
        f"Old File: {diff['old_file']}",
        f"New File: {diff['new_file']}",
        f"Status:   {'UNCHANGED' if diff['unchanged'] else 'CHANGED'}",
        f"Added Rows: {diff['added_rows_count']} | Removed Rows: {diff['removed_rows_count']} | Changed Rows: {diff['changed_rows_count']} | Changed Cells: {diff['changed_cells_count']}",
        f"Added Findings: {diff['added_findings_count']} | Removed Findings: {diff['removed_findings_count']}",
        f"Newly Introduced Gene Coercions: {diff['newly_introduced_coercions']}",
        f"Changed Formula Caches:          {diff['changed_formula_caches']}",
    ]
    if diff["changed_rows"]:
        lines.append("\nChanged Contents:")
        for row in diff["changed_rows"]:
            label = row["key"] if diff["content"].get("key_col") else row["old_row"]
            for change in row["changes"]:
                lines.append(
                    f"  ~ {row['sheet']} key={label!r} {change['column']}: "
                    f"{_diff_value_text(change['old'])} -> {_diff_value_text(change['new'])}"
                )
    if diff["added_rows"]:
        lines.append("\nAdded Rows:")
        for row in diff["added_rows"]:
            lines.append(f"  + {row['sheet']} key={row['key']!r} {row['values']}")
    if diff["removed_rows"]:
        lines.append("\nRemoved Rows:")
        for row in diff["removed_rows"]:
            lines.append(f"  - {row['sheet']} key={row['key']!r} {row['values']}")
    if diff["added_findings"]:
        lines.append("\nNewly Introduced Findings:")
        for f in diff["added_findings"]:
            lines.append(f"  + [{f['severity']}] {f['code']} at {f['sheet']}!{f['cell']}: {f['message']}")
    return "\n".join(lines) + "\n"


def format_diff_markdown(diff: dict[str, Any]) -> str:
    lines = [
        "# Sheet Happens Workbook Diff Report",
        "",
        f"- Old File: `{diff['old_file']}`",
        f"- New File: `{diff['new_file']}`",
        f"- Status: **{'UNCHANGED' if diff['unchanged'] else 'CHANGED'}**",
        f"- Added Rows: **{diff['added_rows_count']}**",
        f"- Removed Rows: **{diff['removed_rows_count']}**",
        f"- Changed Rows: **{diff['changed_rows_count']}**",
        f"- Changed Cells: **{diff['changed_cells_count']}**",
        f"- Newly Introduced Gene Coercions: **{diff['newly_introduced_coercions']}**",
        f"- Changed Formula Caches: **{diff['changed_formula_caches']}**",
        "",
    ]
    if diff["changed_rows"]:
        lines.append("## Changed Contents")
        lines.append("| Sheet | Key | Column | Old | New |")
        lines.append("| --- | --- | --- | --- | --- |")
        for row in diff["changed_rows"]:
            label = row["key"] if diff["content"].get("key_col") else row["old_row"]
            for change in row["changes"]:
                lines.append(
                    f"| {_diff_value_text(row['sheet'])} | {_diff_value_text(label)} | "
                    f"{_diff_value_text(change['column'])} | {_diff_value_text(change['old'])} | "
                    f"{_diff_value_text(change['new'])} |"
                )
        lines.append("")
    if diff["added_rows"] or diff["removed_rows"]:
        lines.append("## Added and Removed Rows")
        for row in diff["added_rows"]:
            lines.append(f"- Added `{row['sheet']}` key `{row['key']}`: `{row['values']}`")
        for row in diff["removed_rows"]:
            lines.append(f"- Removed `{row['sheet']}` key `{row['key']}`: `{row['values']}`")
        lines.append("")
    if diff["added_findings"]:
        lines.append("## Newly Introduced Findings")
        lines.append("| Severity | Code | Location | Message |")
        lines.append("| --- | --- | --- | --- |")
        for f in diff["added_findings"]:
            lines.append(f"| {f['severity']} | `{f['code']}` | `{f['sheet']}!{f['cell']}` | {f['message']} |")
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sheetfix",
        description="Sheet Happens — catch Excel gene-date coercions, stale formulas, hidden rows, color-only labels, and CSV disasters before analysis.",
        epilog="Remember: Excel quietly turns genes into Tuesdays. Always inspect the crime scene first.",
    )
    p.add_argument("files", nargs="*", help="XLSX, XLSM, CSV, TSV files or directories to audit.")
    p.add_argument("--sheet", help="Inspect only this sheet name or 1-based sheet index.")
    p.add_argument("--config", help="Optional JSON config file (color_labels, extra_sentinels, header_rows).")
    p.add_argument("--export-clean", metavar="DIR", help="Write clean UTF-8 CSV and JSONL outputs to DIR.")
    p.add_argument("--receipt", metavar="FILE", help="Write SHA-256 repair receipt JSON to FILE.")
    p.add_argument("--include-hidden", action="store_true", help="Retain hidden rows on export with _row_hidden=true.")
    p.add_argument("--extract-color-labels", action="store_true", help="Persist cell fill colors into _cell_highlight_color.")
    p.add_argument("--locale", choices=["auto", "us", "eu"], default="auto", help="Numeric locale parser mode for CSV files.")
    p.add_argument("--output", "-o", metavar="FILE", help="Write report output to FILE instead of stdout.")
    p.add_argument("--html", metavar="FILE", help="Write offline dark-mode HTML Crime Scene Dossier to FILE.")
    p.add_argument("--format", choices=["text", "json", "markdown", "sarif"], default="text", help="Report output format.")
    p.add_argument("--diff", action="store_true", help="Compare two workbook versions cell by cell (requires 2 input files).")
    p.add_argument("--key-col", help="Optional column header name to key rows for diff comparison.")
    p.add_argument("--fail-on", choices=["corruption", "warning"], help="Exit with code 1 when findings reach this threshold.")
    p.add_argument("--dry-run", action="store_true", help="Audit without writing --export-clean or --receipt files.")
    p.add_argument("--verbose", "-v", action="store_true", help="Print suggested fixes and flattened header previews.")
    p.add_argument("--version", action="version", version=f"sheetfix (Sheet Happens) {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.files:
        parser.print_help(sys.stderr)
        return 2

    try:
        cfg = _load_config(args.config)
        inputs = _expand_inputs(args.files)
        if not inputs:
            print("sheetfix: no supported .xlsx/.xlsm/.csv/.tsv files found.", file=sys.stderr)
            return 2
        hgnc_map = load_hgnc_date_map()

        if args.diff:
            if len(inputs) < 2:
                print("sheetfix: --diff requires two input files.", file=sys.stderr)
                return 2
            diff_res = diff_workbooks(inputs[0], inputs[1], args, cfg, hgnc_map)
            if args.format == "json":
                rendered = json.dumps(diff_res, indent=2, ensure_ascii=False) + "\n"
            elif args.format == "markdown":
                rendered = format_diff_markdown(diff_res)
            else:
                rendered = format_diff_text(diff_res)

            if args.output:
                out_p = Path(args.output)
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_text(rendered, encoding="utf-8")
            else:
                sys.stdout.write(rendered)
            return 0 if diff_res["unchanged"] else 1

        reports: list[WorkbookAuditReport] = []
        receipts: list[RepairReceipt] = []
        for path in inputs:
            if args.verbose:
                print(f"[sheetfix] dusting {path.name} for Excel fingerprints...", file=sys.stderr)
            rep, rec = audit_file(path, args, cfg, hgnc_map)
            reports.append(rep)
            receipts.append(rec)

        if args.receipt and not args.dry_run:
            rec_path = Path(args.receipt)
            if len(receipts) == 1:
                write_receipt(rec_path, receipts[0])
            else:
                rec_path.parent.mkdir(parents=True, exist_ok=True)
                bundle = {
                    "schema_version": "1.0",
                    "tool": "sheet-happens",
                    "version": __version__,
                    "timestamp_utc": utc_now_iso(),
                    "receipts": [r.to_dict() for r in receipts],
                }
                rec_path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        if args.html and not args.dry_run:
            render_html_dossier(reports, Path(args.html))

        if args.format == "json":
            payload = {
                "tool": "sheet-happens",
                "version": __version__,
                "dry_run": bool(args.dry_run),
                "reports": [r.to_dict() for r in reports],
                "receipts": [r.to_dict() for r in receipts],
            }
            rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
        elif args.format == "markdown":
            rendered = format_markdown(reports)
        elif args.format == "sarif":
            rendered = format_sarif(reports)
        else:
            rendered = format_text(reports, verbose=args.verbose, dry_run=args.dry_run)

        if args.output:
            out_p = Path(args.output)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(rendered, encoding="utf-8")
        else:
            # Ensure Windows consoles never choke on UTF-8 characters like é
            if hasattr(sys.stdout, "reconfigure"):
                try:
                    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
                except Exception:
                    pass
            sys.stdout.write(rendered)

        total_c = sum(r.corruption_count for r in reports)
        total_w = sum(r.warning_count for r in reports)
        if args.fail_on == "corruption" and total_c > 0:
            return 1
        if args.fail_on == "warning" and (total_c > 0 or total_w > 0):
            return 1
        return 0
    except Exception as exc:
        print(f"sheetfix error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
