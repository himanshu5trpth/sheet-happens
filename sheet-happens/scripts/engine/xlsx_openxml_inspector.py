"""Pure-stdlib OpenXML (.xlsx) forensic reader with ZIP-bomb guards."""

from __future__ import annotations

import datetime as dt
import posixpath
import re
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

from .models import CellFinding, MergeRange, ParsedCell, ParsedSheet, Severity

# Safety bounds against zip bombs and runaway XML expansion
MAX_ENTRY_BYTES = 50 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED = 200 * 1024 * 1024
MAX_COMPRESSION_RATIO = 200

BUILTIN_DATE_FMT_IDS = {
    14, 15, 16, 17, 18, 19, 20, 21, 22,
    27, 28, 29, 30, 31, 32, 33, 34, 35, 36,
    45, 46, 47,
    50, 51, 52, 53, 54, 55, 56, 57, 58,
}

# Subset of Excel legacy indexed colors (BIFF8 default palette)
INDEXED_COLORS: dict[int, str] = {
    0: "000000", 1: "FFFFFF", 2: "FF0000", 3: "00FF00", 4: "0000FF",
    5: "FFFF00", 6: "FF00FF", 7: "00FFFF", 8: "000000", 9: "FFFFFF",
    10: "FF0000", 11: "00FF00", 12: "0000FF", 13: "FFFF00", 14: "FF00FF",
    15: "00FFFF", 16: "800000", 17: "008000", 18: "000080", 19: "808000",
    20: "800080", 21: "008080", 22: "C0C0C0", 23: "808080", 26: "FFFFCC",
    27: "CCFFFF", 29: "FF8080", 34: "CCFFFF", 35: "CCFFCC", 36: "FFFF99",
    37: "99CCFF", 38: "FF99CC", 39: "CC99FF", 40: "FFCC99", 41: "3366FF",
    43: "99CC00", 44: "FFCC00", 45: "FF9900", 46: "FF6600", 51: "FFCC00",
    52: "FF9900", 53: "FF6600", 64: "FFFFFF", 65: "FFFFFF",
}

# Office default theme palette fallback (accent/base colors)
THEME_COLORS: dict[int, str] = {
    0: "FFFFFF", 1: "000000", 2: "E7E6E6", 3: "44546A",
    4: "4472C4", 5: "ED7D31", 6: "A5A5A5", 7: "FFC000",
    8: "5B9BD5", 9: "70AD47",
}

_CELL_REF_RE = re.compile(r"^\$?([A-Za-z]+)\$?(\d+)$")
_REL_ID_RE = re.compile(r"\}id$|^id$")
_QUOTED_RE = re.compile(r'"[^"]*"')
_BRACKET_RE = re.compile(r"\[[^\]]*\]")
_ESCAPED_CHAR_RE = re.compile(r"\\.")


def _local(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def col_letters_to_index(letters: str) -> int:
    idx = 0
    for ch in letters.upper():
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx


def col_index_to_letters(index: int) -> str:
    chars: list[str] = []
    n = index
    while n > 0:
        n, rem = divmod(n - 1, 26)
        chars.append(chr(ord("A") + rem))
    return "".join(reversed(chars))


def parse_cell_ref(ref: str) -> tuple[int, int] | None:
    m = _CELL_REF_RE.match(ref.strip())
    if not m:
        return None
    return int(m.group(2)), col_letters_to_index(m.group(1))


def excel_serial_to_iso(serial: float, date1904: bool = False) -> str | None:
    """Convert Excel date serial to ISO-8601 string, honoring 1900 leap-year bug."""
    if serial < 0 or serial > 2958465:  # beyond 9999-12-31
        return None
    whole = int(serial)
    frac = serial - whole
    if date1904:
        base = dt.date(1904, 1, 1) + dt.timedelta(days=whole)
    else:
        if whole == 0:
            base = dt.date(1900, 1, 1)
        elif whole < 60:
            base = dt.date(1899, 12, 31) + dt.timedelta(days=whole)
        elif whole == 60:
            # Excel's notorious phantom 1900-02-29
            return "1900-02-29"
        else:
            base = dt.date(1899, 12, 30) + dt.timedelta(days=whole)
    if frac > 1e-6:
        total_seconds = round(frac * 86400)
        h, rem = divmod(total_seconds, 3600)
        m, s = divmod(rem, 60)
        if h >= 24:
            base = base + dt.timedelta(days=1)
            h -= 24
        return f"{base.isoformat()}T{h:02d}:{m:02d}:{s:02d}"
    return base.isoformat()


def is_date_format_code(code: str | None) -> bool:
    if not code:
        return False
    # Check first positive section before semicolon
    section = code.split(";")[0]
    cleaned = _QUOTED_RE.sub("", section)
    cleaned = _BRACKET_RE.sub("", cleaned)
    cleaned = _ESCAPED_CHAR_RE.sub("", cleaned)
    low = cleaned.lower()
    # Reject numeric currency/percent/scientific formats
    if "#" in low or "e+" in low or "e-" in low:
        return False
    # Must contain day, month, or year token (excluding standalone time-only formats)
    has_ymd = bool(re.search(r"[yd]|(?<!h)(?<!:)[m]+(?!:)", low))
    has_date_sep = bool(re.search(r"[-/., ]", cleaned))
    if re.search(r"\b(yyyy|yy|mmm|mmmm|dd)\b", low):
        return True
    if has_ymd and has_date_sep and re.search(r"(m{1,4}.*d|d.*m{1,4}|y{2,4}.*m|m.*y{2,4})", low):
        return True
    return False


def _apply_tint(hex_rgb: str, tint: float) -> str:
    r = int(hex_rgb[0:2], 16)
    g = int(hex_rgb[2:4], 16)
    b = int(hex_rgb[4:6], 16)
    if tint < 0:
        factor = 1.0 + tint
        r, g, b = int(round(r * factor)), int(round(g * factor)), int(round(b * factor))
    elif tint > 0:
        r = int(round(r * (1.0 - tint) + 255 * tint))
        g = int(round(g * (1.0 - tint) + 255 * tint))
        b = int(round(b * (1.0 - tint) + 255 * tint))
    r = max(0, min(255, r))
    g = max(0, min(255, g))
    b = max(0, min(255, b))
    return f"{r:02X}{g:02X}{b:02X}"


def describe_fill_color(hex_rgb: str | None) -> str | None:
    if not hex_rgb:
        return None
    h = hex_rgb.upper().lstrip("#")
    if len(h) == 8:
        h = h[2:]
    if len(h) != 6:
        return None
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    if r >= 248 and g >= 248 and b >= 248:
        return None
    if r >= 200 and g >= 180 and b <= 195 and (min(r, g) - b) >= 30:
        return "yellow"
    if r >= 200 and g <= 215 and b <= 215 and (r - max(g, b)) >= 30:
        return "red"
    if r <= 190 and g >= 190 and b <= 190:
        return "green"
    if r <= 190 and g <= 215 and b >= 200:
        return "blue"
    if r >= 210 and 130 <= g <= 200 and b <= 140:
        return "orange"
    if abs(r - g) < 18 and abs(g - b) < 18:
        return "gray"
    return f"#{h}"


def _safe_read_xml(zf: zipfile.ZipFile, member_path: str) -> ET.Element:
    norm = posixpath.normpath(member_path.lstrip("/"))
    if norm.startswith("..") or "/../" in norm:
        raise ValueError(f"Unsafe ZIP member path: {member_path}")
    info = zf.getinfo(norm)
    if info.file_size > MAX_ENTRY_BYTES:
        raise ValueError(f"XML member {norm} exceeds {MAX_ENTRY_BYTES} bytes safety limit")
    if info.compress_size > 0 and info.file_size > 1024 * 1024:
        ratio = info.file_size / info.compress_size
        if ratio > MAX_COMPRESSION_RATIO:
            raise ValueError(f"ZIP bomb suspicion on {norm} (ratio {ratio:.0f}x)")
    data = zf.read(norm)
    return ET.fromstring(data)


def _check_archive_limits(zf: zipfile.ZipFile) -> None:
    total = 0
    for info in zf.infolist():
        if info.filename.startswith("/") or ".." in info.filename.split("/"):
            raise ValueError(f"Unsafe path in XLSX archive: {info.filename}")
        total += info.file_size
        if total > MAX_TOTAL_UNCOMPRESSED:
            raise ValueError(f"XLSX uncompressed size exceeds {MAX_TOTAL_UNCOMPRESSED} bytes")


def _extract_text_from_si(elem: ET.Element) -> str:
    parts: list[str] = []
    for child in elem:
        cname = _local(child.tag)
        if cname == "t":
            if child.text:
                parts.append(child.text)
        elif cname == "r":
            for sub in child:
                if _local(sub.tag) == "t" and sub.text:
                    parts.append(sub.text)
    return "".join(parts)


def _parse_shared_strings(zf: zipfile.ZipFile, names: set[str]) -> list[str]:
    if "xl/sharedStrings.xml" not in names:
        return []
    root = _safe_read_xml(zf, "xl/sharedStrings.xml")
    strings: list[str] = []
    for child in root:
        if _local(child.tag) == "si":
            strings.append(_extract_text_from_si(child))
    return strings


def _resolve_color_elem(color_elem: ET.Element) -> str | None:
    rgb = color_elem.attrib.get("rgb")
    if rgb:
        h = rgb.upper().lstrip("#")
        if len(h) == 8:
            alpha = int(h[0:2], 16)
            if alpha == 0:
                return None
            h = h[2:]
        if len(h) == 6:
            return h
    indexed = color_elem.attrib.get("indexed")
    if indexed is not None:
        try:
            idx = int(indexed)
            if idx in INDEXED_COLORS:
                return INDEXED_COLORS[idx]
        except ValueError:
            pass
    theme = color_elem.attrib.get("theme")
    if theme is not None:
        try:
            t_idx = int(theme)
            base = THEME_COLORS.get(t_idx)
            if base:
                tint_str = color_elem.attrib.get("tint")
                if tint_str:
                    return _apply_tint(base, float(tint_str))
                return base
        except ValueError:
            pass
    return None


def expand_sqref_range(sqref_str: str) -> list[tuple[int, int]]:
    coords: list[tuple[int, int]] = []
    for part in sqref_str.split():
        if ":" in part:
            start_s, end_s = part.split(":", 1)
            p1 = parse_cell_ref(start_s)
            p2 = parse_cell_ref(end_s)
            if p1 and p2:
                r1, c1 = p1
                r2, c2 = p2
                for r in range(min(r1, r2), max(r1, r2) + 1):
                    for c in range(min(c1, c2), max(c1, c2) + 1):
                        coords.append((r, c))
        else:
            p = parse_cell_ref(part)
            if p:
                coords.append(p)
    return coords


def _parse_styles(zf: zipfile.ZipFile, names: set[str]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if "xl/styles.xml" not in names:
        return [], []
    root = _safe_read_xml(zf, "xl/styles.xml")
    custom_fmts: dict[int, str] = {}
    fills: list[tuple[str | None, str]] = []
    cell_xfs: list[dict[str, Any]] = []
    dxfs: list[dict[str, Any]] = []

    for child in root:
        name = _local(child.tag)
        if name == "numFmts":
            for nf in child:
                if _local(nf.tag) == "numFmt":
                    fid_s = nf.attrib.get("numFmtId")
                    fcode = nf.attrib.get("formatCode", "")
                    if fid_s is not None:
                        try:
                            custom_fmts[int(fid_s)] = fcode
                        except ValueError:
                            pass
        elif name == "fills":
            for fill in child:
                if _local(fill.tag) != "fill":
                    continue
                fg_hex: str | None = None
                ptype = "none"
                for sub in fill:
                    if _local(sub.tag) == "patternFill":
                        ptype = sub.attrib.get("patternType", "none")
                        if ptype in ("none", "gray125", "gray0625"):
                            continue
                        for c in sub:
                            if _local(c.tag) == "fgColor":
                                fg_hex = _resolve_color_elem(c)
                                break
                fills.append((fg_hex, ptype))
        elif name == "dxfs":
            for dxf in child:
                if _local(dxf.tag) != "dxf":
                    continue
                fg_hex: str | None = None
                ptype = "none"
                for sub in dxf:
                    if _local(sub.tag) == "fill":
                        for pf in sub:
                            if _local(pf.tag) == "patternFill":
                                ptype = pf.attrib.get("patternType", "none")
                                for c in pf:
                                    if _local(c.tag) in ("fgColor", "bgColor"):
                                        color_cand = _resolve_color_elem(c)
                                        if color_cand:
                                            fg_hex = color_cand
                                            break
                fill_name = describe_fill_color(fg_hex)
                fg_hex_clean = f"#{fg_hex}" if fill_name else None
                dxfs.append({"fill_hex": fg_hex_clean, "fill_name": fill_name, "pattern_type": ptype})
        elif name == "cellXfs":
            for xf in child:
                if _local(xf.tag) != "xf":
                    continue
                try:
                    num_fmt_id = int(xf.attrib.get("numFmtId", "0"))
                except ValueError:
                    num_fmt_id = 0
                try:
                    fill_id = int(xf.attrib.get("fillId", "0"))
                except ValueError:
                    fill_id = 0
                fmt_code = custom_fmts.get(num_fmt_id)
                is_date = num_fmt_id in BUILTIN_DATE_FMT_IDS or is_date_format_code(fmt_code)
                fg_hex: str | None = None
                ptype = "none"
                if 0 <= fill_id < len(fills):
                    fg_hex, ptype = fills[fill_id]
                fill_name = describe_fill_color(fg_hex)
                if fill_name is None:
                    fg_hex_clean = None
                else:
                    fg_hex_clean = f"#{fg_hex}"
                cell_xfs.append(
                    {
                        "num_fmt_id": num_fmt_id,
                        "format_code": fmt_code,
                        "is_date_fmt": is_date,
                        "fill_hex": fg_hex_clean,
                        "fill_name": fill_name,
                        "pattern_type": ptype,
                    }
                )
    return cell_xfs, dxfs


def _parse_rels(zf: zipfile.ZipFile, names: set[str]) -> dict[str, str]:
    rel_path = "xl/_rels/workbook.xml.rels"
    if rel_path not in names:
        return {}
    root = _safe_read_xml(zf, rel_path)
    mapping: dict[str, str] = {}
    for rel in root:
        if _local(rel.tag) != "Relationship":
            continue
        rid = rel.attrib.get("Id")
        target = rel.attrib.get("Target", "")
        if not rid or not target:
            continue
        if target.startswith("/"):
            resolved = posixpath.normpath(target.lstrip("/"))
        else:
            resolved = posixpath.normpath(posixpath.join("xl", target))
        mapping[rid] = resolved
    return mapping


def _get_rid(elem: ET.Element) -> str | None:
    for k, v in elem.attrib.items():
        if _REL_ID_RE.search(k):
            return v
    return None


def _parse_worksheet(
    zf: zipfile.ZipFile,
    path: str,
    sheet_name: str,
    index: int,
    sheet_id: str,
    state: str,
    date1904: bool,
    shared_strings: list[str],
    styles: list[dict[str, Any]],
    dxfs: list[dict[str, Any]] | None = None,
) -> ParsedSheet:
    root = _safe_read_xml(zf, path)
    hidden_rows: list[int] = []
    hidden_cols_set: set[int] = set()
    merges: list[MergeRange] = []
    cells: dict[tuple[int, int], ParsedCell] = {}
    rows_map: dict[int, dict[int, ParsedCell]] = {}
    shared_formulas: dict[str, str] = {}
    max_row = 0
    max_col = 0

    dxfs_list = dxfs or []
    cond_fills: dict[tuple[int, int], dict[str, Any]] = {}
    for cf_node in root.findall(".//{*}conditionalFormatting"):
        sqref = cf_node.attrib.get("sqref", "")
        for rule_node in cf_node.findall(".//{*}cfRule"):
            dxf_id_s = rule_node.attrib.get("dxfId")
            if dxf_id_s is not None:
                try:
                    dxf_id = int(dxf_id_s)
                    if 0 <= dxf_id < len(dxfs_list) and dxfs_list[dxf_id].get("fill_name"):
                        fill_info = dxfs_list[dxf_id]
                        for r, c in expand_sqref_range(sqref):
                            cond_fills[(r, c)] = fill_info
                except ValueError:
                    pass

    for child in root:
        tag = _local(child.tag)
        if tag == "cols":
            for col_el in child:
                if _local(col_el.tag) != "col":
                    continue
                if col_el.attrib.get("hidden") in ("1", "true", "True"):
                    try:
                        cmin = int(col_el.attrib.get("min", "0"))
                        cmax = int(col_el.attrib.get("max", str(cmin)))
                    except ValueError:
                        continue
                    for cidx in range(cmin, min(cmax, cmin + 500) + 1):
                        hidden_cols_set.add(cidx)
        elif tag == "mergeCells":
            for mc in child:
                if _local(mc.tag) != "mergeCell":
                    continue
                ref = mc.attrib.get("ref", "")
                if ":" not in ref:
                    continue
                left, right = ref.split(":", 1)
                p1 = parse_cell_ref(left)
                p2 = parse_cell_ref(right)
                if p1 and p2:
                    r1, c1 = p1
                    r2, c2 = p2
                    merges.append(
                        MergeRange(
                            ref=ref,
                            min_row=min(r1, r2),
                            min_col=min(c1, c2),
                            max_row=max(r1, r2),
                            max_col=max(c1, c2),
                        )
                    )
                    max_row = max(max_row, r1, r2)
                    max_col = max(max_col, c1, c2)
        elif tag == "sheetData":
            auto_row = 0
            for row_el in child:
                if _local(row_el.tag) != "row":
                    continue
                r_attr = row_el.attrib.get("r")
                if r_attr:
                    try:
                        row_idx = int(r_attr)
                    except ValueError:
                        row_idx = auto_row + 1
                else:
                    row_idx = auto_row + 1
                auto_row = row_idx
                is_hidden_row = row_el.attrib.get("hidden") in ("1", "true", "True")
                if is_hidden_row:
                    hidden_rows.append(row_idx)
                auto_col = 0
                for c_el in row_el:
                    if _local(c_el.tag) != "c":
                        continue
                    ref = c_el.attrib.get("r", "")
                    coords = parse_cell_ref(ref) if ref else None
                    if coords:
                        r_idx, c_idx = coords
                    else:
                        r_idx, c_idx = row_idx, auto_col + 1
                        ref = f"{col_index_to_letters(c_idx)}{r_idx}"
                    auto_col = c_idx
                    max_row = max(max_row, r_idx)
                    max_col = max(max_col, c_idx)

                    cell_type = c_el.attrib.get("t", "n")
                    style_idx_s = c_el.attrib.get("s")
                    style_info: dict[str, Any] = {}
                    if style_idx_s is not None:
                        try:
                            si = int(style_idx_s)
                            if 0 <= si < len(styles):
                                style_info = styles[si]
                        except ValueError:
                            pass

                    formula_text: str | None = None
                    formula_type: str | None = None
                    cached_text: str | None = None
                    inline_text: str | None = None

                    for sub in c_el:
                        stag = _local(sub.tag)
                        if stag == "f":
                            formula_type = sub.attrib.get("t")
                            f_si = sub.attrib.get("si")
                            if sub.text is not None and sub.text != "":
                                formula_text = sub.text
                                if formula_type == "shared" and f_si is not None:
                                    shared_formulas[f_si] = formula_text
                            elif formula_type == "shared" and f_si is not None:
                                formula_text = shared_formulas.get(f_si)
                        elif stag == "v":
                            cached_text = sub.text
                        elif stag == "is":
                            inline_text = _extract_text_from_si(sub)

                    raw_text = cached_text
                    value: Any = None
                    is_date_fmt = bool(style_info.get("is_date_fmt", False))
                    date_iso: str | None = None

                    if cell_type == "s" and cached_text is not None:
                        try:
                            idx = int(cached_text)
                            value = shared_strings[idx] if 0 <= idx < len(shared_strings) else ""
                            raw_text = value
                        except ValueError:
                            value = cached_text
                    elif cell_type == "inlineStr":
                        value = inline_text or ""
                        raw_text = value
                    elif cell_type == "str":
                        value = cached_text or ""
                        raw_text = value
                    elif cell_type == "b":
                        value = cached_text == "1"
                        raw_text = "TRUE" if value else "FALSE"
                    elif cell_type == "e":
                        value = cached_text or "#ERROR!"
                        raw_text = value
                    else:
                        if cached_text is not None and cached_text != "":
                            try:
                                num = float(cached_text)
                                if num.is_integer() and "e" not in cached_text.lower() and "." not in cached_text:
                                    value = int(cached_text)
                                else:
                                    value = num
                                if is_date_fmt:
                                    date_iso = excel_serial_to_iso(num, date1904=date1904)
                            except ValueError:
                                value = cached_text
                        else:
                            value = None

                    fill_hex = style_info.get("fill_hex")
                    fill_name = style_info.get("fill_name")
                    fill_source = "static"

                    if not fill_hex and (r_idx, c_idx) in cond_fills:
                        cf_info = cond_fills[(r_idx, c_idx)]
                        fill_hex = cf_info["fill_hex"]
                        fill_name = cf_info["fill_name"]
                        fill_source = "conditional"

                    cell = ParsedCell(
                        ref=ref,
                        row=r_idx,
                        col=c_idx,
                        raw_type=cell_type,
                        value=value,
                        raw_text=raw_text,
                        formula=formula_text,
                        formula_type=formula_type,
                        cached_value=cached_text,
                        num_fmt_id=style_info.get("num_fmt_id"),
                        format_code=style_info.get("format_code"),
                        is_date_fmt=is_date_fmt,
                        date_iso=date_iso,
                        fill_hex=fill_hex,
                        fill_name=fill_name,
                        fill_source=fill_source,
                        is_hidden_row=is_hidden_row,
                        is_hidden_col=c_idx in hidden_cols_set,
                    )
                    cells[(r_idx, c_idx)] = cell
                    rows_map.setdefault(r_idx, {})[c_idx] = cell

    return ParsedSheet(
        name=sheet_name,
        index=index,
        sheet_id=sheet_id,
        state=state,
        path=path,
        date1904=date1904,
        max_row=max_row,
        max_col=max_col,
        hidden_rows=sorted(set(hidden_rows)),
        hidden_cols=sorted(hidden_cols_set),
        merges=merges,
        cells=cells,
        rows=rows_map,
    )


def inspect_xlsx_workbook(
    path: Path,
    sheet_filter: str | None = None,
) -> tuple[list[ParsedSheet], bool, list[CellFinding]]:
    """Parse an .xlsx archive and emit structural OpenXML findings."""
    findings: list[CellFinding] = []
    file_label = str(path)

    with zipfile.ZipFile(path, "r") as zf:
        _check_archive_limits(zf)
        names = set(zf.namelist())
        if "xl/workbook.xml" not in names:
            raise ValueError(f"Not a valid OpenXML workbook (missing xl/workbook.xml): {path}")

        wb_root = _safe_read_xml(zf, "xl/workbook.xml")
        date1904 = False
        sheet_entries: list[tuple[str, str, str, str | None]] = []

        for child in wb_root:
            tag = _local(child.tag)
            if tag == "workbookPr":
                if child.attrib.get("date1904") in ("1", "true", "True"):
                    date1904 = True
            elif tag == "sheets":
                for sh in child:
                    if _local(sh.tag) != "sheet":
                        continue
                    sname = sh.attrib.get("name", "Sheet")
                    sid = sh.attrib.get("sheetId", "")
                    state = sh.attrib.get("state", "visible")
                    rid = _get_rid(sh)
                    sheet_entries.append((sname, sid, state, rid))

        rels = _parse_rels(zf, names)
        shared_strings = _parse_shared_strings(zf, names)
        styles, dxfs = _parse_styles(zf, names)

        if date1904:
            findings.append(
                CellFinding(
                    file=file_label,
                    sheet="(workbook)",
                    cell="-",
                    row=0,
                    col=0,
                    code="DATE_1904_EPOCH",
                    severity=Severity.WARNING,
                    message="Workbook uses the 1904 Mac Excel date system; dates shift by 4 years + 1 day if copied into a 1900 workbook.",
                    suggested_fix="Normalize all dates to ISO-8601 (YYYY-MM-DD) before sharing.",
                )
            )

        parsed_sheets: list[ParsedSheet] = []
        for idx, (sname, sid, state, rid) in enumerate(sheet_entries, start=1):
            if state in ("hidden", "veryHidden"):
                findings.append(
                    CellFinding(
                        file=file_label,
                        sheet=sname,
                        cell="-",
                        row=0,
                        col=0,
                        code="HIDDEN_SHEET",
                        severity=Severity.WARNING,
                        message=f"Sheet '{sname}' has state='{state}'. It hides stale drafts or excluded records from casual reviewers.",
                        suggested_fix="Confirm whether this sheet should be deleted or explicitly audited with --sheet.",
                        details={"state": state},
                    )
                )

            if sheet_filter is not None:
                if sheet_filter.isdigit():
                    if int(sheet_filter) != idx:
                        continue
                elif sheet_filter.lower() != sname.lower():
                    continue

            resolved = rels.get(rid) if rid else f"xl/worksheets/sheet{idx}.xml"
            if not resolved or resolved not in names:
                findings.append(
                    CellFinding(
                        file=file_label,
                        sheet=sname,
                        cell="-",
                        row=0,
                        col=0,
                        code="MISSING_SHEET_XML",
                        severity=Severity.CORRUPTION,
                        message=f"Worksheet XML '{resolved}' referenced by '{sname}' is missing from archive.",
                    )
                )
                continue

            ps = _parse_worksheet(
                zf=zf,
                path=resolved,
                sheet_name=sname,
                index=idx,
                sheet_id=sid,
                state=state,
                date1904=date1904,
                shared_strings=shared_strings,
                styles=styles,
                dxfs=dxfs,
            )
            parsed_sheets.append(ps)

            if ps.hidden_rows:
                findings.append(
                    CellFinding(
                        file=file_label,
                        sheet=sname,
                        cell=f"Rows {ps.hidden_rows}",
                        row=ps.hidden_rows[0],
                        col=0,
                        code="HIDDEN_ROWS",
                        severity=Severity.WARNING,
                        message=f"{len(ps.hidden_rows)} hidden row(s) detected ({', '.join(map(str, ps.hidden_rows[:10]))}). Excluded by default on export.",
                        suggested_fix="Verify excluded rows are intentional; pass --include-hidden to retain them with a _row_hidden marker.",
                        details={"hidden_rows": ps.hidden_rows},
                    )
                )

            if ps.hidden_cols:
                col_labels = [col_index_to_letters(c) for c in ps.hidden_cols]
                findings.append(
                    CellFinding(
                        file=file_label,
                        sheet=sname,
                        cell=f"Cols {','.join(col_labels)}",
                        row=0,
                        col=ps.hidden_cols[0],
                        code="HIDDEN_COLUMNS",
                        severity=Severity.WARNING,
                        message=f"{len(ps.hidden_cols)} hidden column(s) detected ({', '.join(col_labels)}).",
                        suggested_fix="Inspect hidden columns before merging or publishing this dataset.",
                        details={"hidden_cols": ps.hidden_cols, "col_letters": col_labels},
                    )
                )

            # Flag Excel error cells inside the worksheet
            for cell in ps.cells.values():
                if cell.raw_type == "e" or (isinstance(cell.value, str) and cell.value in {
                    "#REF!", "#DIV/0!", "#VALUE!", "#NAME?", "#N/A", "#NUM!", "#NULL!"
                }):
                    findings.append(
                        CellFinding(
                            file=file_label,
                            sheet=sname,
                            cell=cell.ref,
                            row=cell.row,
                            col=cell.col,
                            code="EXCEL_ERROR_CELL",
                            severity=Severity.CORRUPTION,
                            message=f"Formula error token {cell.value!r} baked into cell {cell.ref}.",
                            raw_value=cell.value,
                            suggested_fix="Fix upstream formula reference or replace explicitly with missing-value marker.",
                            details={"formula": cell.formula},
                        )
                    )

        if sheet_filter is not None and not parsed_sheets:
            raise ValueError(f"Sheet filter {sheet_filter!r} matched no sheets in {path}")

    return parsed_sheets, date1904, findings
