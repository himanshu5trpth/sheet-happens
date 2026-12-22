"""OpenDocument Spreadsheet (.ods) stdlib inspector for Sheet Happens."""

from __future__ import annotations

import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

from engine.models import ParsedCell, ParsedSheet
from engine.xlsx_openxml_inspector import col_index_to_letters

NS = {
    "table": "urn:oasis:names:tc:opendocument:xmlns:table:1.0",
    "text": "urn:oasis:names:tc:opendocument:xmlns:text:1.0",
    "office": "urn:oasis:names:tc:opendocument:xmlns:office:1.0",
}


def inspect_ods_file(path: Path) -> list[ParsedSheet]:
    if not zipfile.is_zipfile(path):
        raise ValueError(f"Not a valid ODS zip archive: {path.name}")

    with zipfile.ZipFile(path, "r") as zf:
        if "content.xml" not in zf.namelist():
            raise ValueError("content.xml missing from ODS archive")
        content_bytes = zf.read("content.xml")

    root = ET.fromstring(content_bytes)
    sheets: list[ParsedSheet] = []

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
        for row_node in s_node.findall("table:table-row", NS):
            col_idx = 1
            row_cells: dict[int, ParsedCell] = {}

            for cell_node in row_node.findall("table:table-cell", NS):
                repeat_str = cell_node.get(f"{{{NS['table']}}}number-columns-repeated")
                repeat_count = int(repeat_str) if repeat_str else 1

                if repeat_count > 100 and not cell_node.findall("text:p", NS):
                    break

                val_type = cell_node.get(f"{{{NS['office']}}}value-type") or "string"
                p_nodes = cell_node.findall("text:p", NS)
                raw_text = "\n".join("".join(p.itertext()) for p in p_nodes) if p_nodes else None

                value: Any = raw_text
                if val_type == "float" and raw_text:
                    try:
                        value = float(raw_text)
                    except ValueError:
                        pass

                for _ in range(min(repeat_count, 256)):
                    if raw_text or value is not None:
                        ref = f"{col_index_to_letters(col_idx)}{row_idx}"
                        cell = ParsedCell(
                            ref=ref,
                            row=row_idx,
                            col=col_idx,
                            raw_type=val_type,
                            value=value,
                            raw_text=raw_text,
                        )
                        parsed_sheet.cells[(row_idx, col_idx)] = cell
                        row_cells[col_idx] = cell

                        if row_idx > parsed_sheet.max_row:
                            parsed_sheet.max_row = row_idx
                        if col_idx > parsed_sheet.max_col:
                            parsed_sheet.max_col = col_idx

                    col_idx += 1

            if row_cells:
                parsed_sheet.rows[row_idx] = row_cells
            row_idx += 1

        sheets.append(parsed_sheet)

    return sheets
