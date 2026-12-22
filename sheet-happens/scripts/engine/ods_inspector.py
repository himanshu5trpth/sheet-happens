"""OpenDocument Spreadsheet (.ods) stdlib inspector for Sheet Happens."""

from __future__ import annotations

import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

from engine.models import MergeRange, ParsedCell, ParsedSheet
from engine.xlsx_openxml_inspector import col_index_to_letters

NS = {
    "table": "urn:oasis:names:tc:opendocument:xmlns:table:1.0",
    "text": "urn:oasis:names:tc:opendocument:xmlns:text:1.0",
    "office": "urn:oasis:names:tc:opendocument:xmlns:office:1.0",
}

MAX_CONTENT_XML_BYTES = 50 * 1024 * 1024
MAX_ODS_ROW = 1048576
MAX_ODS_COL = 16384
MAX_MATERIALIZED_CELLS = 100000
MAX_REPEATED_CELLS = 10000


def _positive_int(value: str | None, default: int = 1) -> int:
    try:
        parsed = int(value) if value is not None else default
    except ValueError:
        return default
    return parsed if parsed > 0 else default


def _cell_value(cell_node: ET.Element) -> tuple[Any, str | None, bool, str | None]:
    """Return value, raw text, date flag and ISO date for an ODS cell."""
    val_type = cell_node.get(f"{{{NS['office']}}}value-type") or "string"
    p_nodes = cell_node.findall("text:p", NS)
    raw_text = "\n".join("".join(p.itertext()) for p in p_nodes) if p_nodes else None

    if val_type == "date":
        date_value = cell_node.get(f"{{{NS['office']}}}date-value") or raw_text
        return date_value, raw_text or date_value, bool(date_value), date_value
    if val_type == "time":
        time_value = cell_node.get(f"{{{NS['office']}}}time-value") or raw_text
        return time_value, raw_text or time_value, False, None
    if val_type == "boolean":
        raw_bool = cell_node.get(f"{{{NS['office']}}}boolean-value")
        if raw_bool is not None:
            return raw_bool.casefold() == "true", raw_text or raw_bool, False, None
    if val_type in ("float", "percentage", "currency"):
        raw_number = cell_node.get(f"{{{NS['office']}}}value")
        candidate = raw_number if raw_number is not None else raw_text
        if candidate:
            try:
                return float(candidate), raw_text or candidate, False, None
            except ValueError:
                pass
    return raw_text, raw_text, False, None


def _iter_rows(table_node: ET.Element) -> list[ET.Element]:
    """Collect rows in document order, including row groups, without nested tables."""
    rows: list[ET.Element] = []

    def visit(node: ET.Element) -> None:
        for child in list(node):
            if child.tag == f"{{{NS['table']}}}table":
                continue
            if child.tag == f"{{{NS['table']}}}table-row":
                rows.append(child)
            else:
                visit(child)

    visit(table_node)
    return rows


def inspect_ods_file(path: Path) -> list[ParsedSheet]:
    if not zipfile.is_zipfile(path):
        raise ValueError(f"Not a valid ODS zip archive: {path.name}")

    with zipfile.ZipFile(path, "r") as zf:
        try:
            info = zf.getinfo("content.xml")
        except KeyError as exc:
            raise ValueError("content.xml missing from ODS archive") from exc
        if info.file_size > MAX_CONTENT_XML_BYTES:
            raise ValueError("content.xml is too large to inspect safely")
        content_bytes = zf.read("content.xml")

    if b"<!DOCTYPE" in content_bytes[:4096].upper():
        raise ValueError("content.xml with a document type declaration is not supported")
    root = ET.fromstring(content_bytes)
    sheets: list[ParsedSheet] = []
    materialized = 0

    sheet_nodes = root.findall(".//table:table", NS)
    for s_idx, s_node in enumerate(sheet_nodes, start=1):
        s_name = s_node.get(f"{{{NS['table']}}}name") or f"Sheet{s_idx}"
        parsed_sheet = ParsedSheet(
            name=s_name,
            index=s_idx,
            sheet_id=str(s_idx),
            state="visible",
            path=f"content.xml#{s_name}",
            date1904=False,
            max_row=0,
            max_col=0,
        )

        row_idx = 1
        for row_node in _iter_rows(s_node):
            if row_idx > MAX_ODS_ROW:
                break
            row_repeat = _positive_int(
                row_node.get(f"{{{NS['table']}}}number-rows-repeated")
            )
            row_repeat = min(row_repeat, MAX_ODS_ROW - row_idx + 1)

            # First parse one physical row. Empty repeated rows only advance
            # the row cursor; nonempty rows are copied within a fixed cap.
            col_idx = 1
            base_cells: list[tuple[int, ParsedCell, int, int]] = []
            for cell_node in list(row_node):
                if cell_node.tag not in (
                    f"{{{NS['table']}}}table-cell",
                    f"{{{NS['table']}}}covered-table-cell",
                ):
                    continue
                if col_idx > MAX_ODS_COL:
                    break
                repeat_count = _positive_int(
                    cell_node.get(f"{{{NS['table']}}}number-columns-repeated")
                )
                repeat_count = min(repeat_count, MAX_ODS_COL - col_idx + 1)
                covered = cell_node.tag.endswith("covered-table-cell")
                value, raw_text, is_date, date_iso = _cell_value(cell_node)
                col_span = _positive_int(
                    cell_node.get(f"{{{NS['table']}}}number-columns-spanned")
                )
                row_span = _positive_int(
                    cell_node.get(f"{{{NS['table']}}}number-rows-spanned")
                )
                col_span = min(col_span, MAX_ODS_COL - col_idx + 1)
                row_span = min(row_span, MAX_ODS_ROW - row_idx + 1)
                has_value = value is not None and value != ""

                if has_value and not covered:
                    copies = min(repeat_count, MAX_REPEATED_CELLS)
                    for offset in range(copies):
                        if materialized >= MAX_MATERIALIZED_CELLS:
                            break
                        cell_col = col_idx + offset
                        ref = f"{col_index_to_letters(cell_col)}{row_idx}"
                        cell = ParsedCell(
                            ref=ref,
                            row=row_idx,
                            col=cell_col,
                            raw_type=cell_node.get(f"{{{NS['office']}}}value-type") or "string",
                            value=value,
                            raw_text=raw_text,
                            cached_value=raw_text,
                            is_date_fmt=is_date,
                            date_iso=date_iso,
                        )
                        base_cells.append((cell_col, cell, col_span, row_span))
                        materialized += 1
                    if col_span > 1 or row_span > 1:
                        end_col = col_idx + col_span - 1
                        end_row = row_idx + row_span - 1
                        if col_span * row_span <= MAX_REPEATED_CELLS:
                            parsed_sheet.merges.append(
                                MergeRange(
                                    ref=(
                                        f"{col_index_to_letters(col_idx)}{row_idx}:"
                                        f"{col_index_to_letters(end_col)}{end_row}"
                                    ),
                                    min_row=row_idx,
                                    min_col=col_idx,
                                    max_row=end_row,
                                    max_col=end_col,
                                )
                            )
                            parsed_sheet.max_row = max(parsed_sheet.max_row, end_row)
                            parsed_sheet.max_col = max(parsed_sheet.max_col, end_col)
                col_idx += repeat_count

            copies_to_make = 1
            if base_cells:
                copies_to_make = min(row_repeat, MAX_REPEATED_CELLS)
            for row_offset in range(copies_to_make):
                current_row = row_idx + row_offset
                row_cells: dict[int, ParsedCell] = {}
                for cell_col, base_cell, _col_span, _row_span in base_cells:
                    if row_offset and materialized >= MAX_MATERIALIZED_CELLS:
                        break
                    if row_offset:
                        cell = ParsedCell(
                            ref=f"{col_index_to_letters(cell_col)}{current_row}",
                            row=current_row,
                            col=cell_col,
                            raw_type=base_cell.raw_type,
                            value=base_cell.value,
                            raw_text=base_cell.raw_text,
                            cached_value=base_cell.cached_value,
                            is_date_fmt=base_cell.is_date_fmt,
                            date_iso=base_cell.date_iso,
                        )
                        materialized += 1
                    else:
                        cell = base_cell
                    parsed_sheet.cells[(current_row, cell_col)] = cell
                    row_cells[cell_col] = cell
                    parsed_sheet.max_row = max(parsed_sheet.max_row, current_row)
                    parsed_sheet.max_col = max(parsed_sheet.max_col, cell_col)
                if row_cells:
                    parsed_sheet.rows[current_row] = row_cells
            row_idx += row_repeat

        sheets.append(parsed_sheet)

    return sheets
