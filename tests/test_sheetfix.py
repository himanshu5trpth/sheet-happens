"""Comprehensive stdlib unittest suite for Sheet Happens (sheetfix)."""

from __future__ import annotations

import csv
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "sheet-happens" / "scripts"
FIXTURE = ROOT / "examples" / "cursed-biomarker-workbook"
CONFIG = ROOT / "sheet-happens" / "assets" / "sheetfix.config.example.json"

sys.path.insert(0, str(SCRIPTS))

import sheetfix  # noqa: E402
from engine.csv_forensics import detect_numeric_locale, normalize_eu_number, repair_mojibake_cell  # noqa: E402
from engine.formula_and_header_rescuer import sha256_file  # noqa: E402
from engine.xlsx_openxml_inspector import excel_serial_to_iso  # noqa: E402


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPTS / "sheetfix.py"), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


class TestSheetHappensEngine(unittest.TestCase):
    def test_excel_1900_and_1904_epochs(self) -> None:
        self.assertEqual(excel_serial_to_iso(1, date1904=False), "1900-01-01")
        self.assertEqual(excel_serial_to_iso(59, date1904=False), "1900-02-28")
        self.assertEqual(excel_serial_to_iso(60, date1904=False), "1900-02-29")
        self.assertEqual(excel_serial_to_iso(61, date1904=False), "1900-03-01")
        self.assertEqual(excel_serial_to_iso(46082, date1904=False), "2026-03-01")
        self.assertEqual(excel_serial_to_iso(0, date1904=True), "1904-01-01")

    def test_mojibake_and_eu_locale_helpers(self) -> None:
        fixed, ok = repair_mojibake_cell("CafÃ©")
        self.assertTrue(ok)
        self.assertEqual(fixed, "Café")
        conv, changed = normalize_eu_number("1.234,56")
        self.assertTrue(changed)
        self.assertEqual(conv, "1234.56")
        loc, eu_n, us_n = detect_numeric_locale([["a", "b"], ["1", "1.234,56"], ["2", "99,5"]])
        self.assertEqual(loc, "eu")
        self.assertEqual(eu_n, 2)
        self.assertEqual(us_n, 0)

    def test_xlsx_fixture_detects_all_corruption_classes(self) -> None:
        xlsx = FIXTURE / "biomarker_study_raw.xlsx"
        res = _run_cli(str(xlsx), "--format", "json", "--dry-run")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        rep = data["reports"][0]
        codes = {f["code"] for f in rep["findings"]}
        expected = {
            "HIDDEN_SHEET",
            "HIDDEN_ROWS",
            "HIDDEN_COLUMNS",
            "EXCEL_ERROR_CELL",
            "GENE_DATE_COERCION",
            "SCI_NOTATION_ID_LOSS",
            "LEADING_ZERO_STRIPPED",
            "STALE_FORMULA_CACHE",
            "COLOR_ONLY_ENCODING",
        }
        self.assertTrue(expected.issubset(codes), f"Missing codes: {expected - codes}")

        # Verify MARCH1, SEPT2, DEC1 mapped cleanly
        gene_fixes = " ".join(
            " ".join(f["details"].get("hgnc_safe_symbols", []))
            for f in rep["findings"]
            if f["code"] == "GENE_DATE_COERCION"
        )
        self.assertIn("MARCHF1", gene_fixes)
        self.assertIn("SEPTIN2", gene_fixes)
        self.assertIn("DELEC1", gene_fixes)

        # Verify merged 2-row headers flattened deterministically
        cohort = next(s for s in rep["sheets"] if s["name"] == "Cohort_Data")
        self.assertIn("patient_info__patient_id", cohort["flattened_headers"])
        self.assertIn("biomarker_readings__week4_val", cohort["flattened_headers"])

        # Verify stale formula recomputation drift
        stale = [f for f in rep["findings"] if f["code"] == "STALE_FORMULA_CACHE"]
        self.assertEqual(len(stale), 1)
        self.assertAlmostEqual(stale[0]["details"]["recomputed_value"], 151.4, places=2)
        self.assertAlmostEqual(stale[0]["details"]["cached_value"], 46.4, places=2)

    def test_csv_fixture_forensics(self) -> None:
        csv_path = FIXTURE / "lab_export_eu.csv"
        res = _run_cli(str(csv_path), "--format", "json", "--dry-run")
        self.assertEqual(res.returncode, 0, res.stderr)
        rep = json.loads(res.stdout)["reports"][0]
        self.assertEqual(rep["delimiter"], ";")
        self.assertEqual(rep["detected_locale"], "eu")
        codes = {f["code"] for f in rep["findings"]}
        self.assertIn("MOJIBAKE_ENCODING", codes)
        self.assertIn("EU_DECIMAL_LOCALE", codes)
        self.assertIn("EXCEL_ERROR_CELL", codes)
        self.assertIn("SENTINEL_MISSING_TOKEN", codes)

    def test_export_clean_include_hidden_color_labels_and_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "clean"
            receipt_file = Path(td) / "receipt.json"
            html_file = Path(td) / "dossier.html"

            res = _run_cli(
                str(FIXTURE / "biomarker_study_raw.xlsx"),
                "--export-clean", str(out_dir),
                "--receipt", str(receipt_file),
                "--html", str(html_file),
                "--extract-color-labels",
                "--config", str(CONFIG),
                "--sheet", "Cohort_Data",
                "--verbose",
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue(receipt_file.is_file())
            self.assertTrue(html_file.is_file())

            html_text = html_file.read_text(encoding="utf-8")
            self.assertIn("Workbook Crime Scene Dossier", html_text)
            self.assertIn("STALE_FORMULA_CACHE", html_text)
            self.assertIn("#FFF59D", html_text)

            rec = json.loads(receipt_file.read_text(encoding="utf-8"))
            self.assertEqual(rec["input_sha256"], sha256_file(FIXTURE / "biomarker_study_raw.xlsx"))
            self.assertEqual(len(rec["hidden_rows_skipped"]), 1)
            self.assertEqual(len(rec["gene_date_flags"]), 3)
            self.assertEqual(len(rec["formula_mismatches"]), 1)

            clean_csv = out_dir / "biomarker_study_raw_clean.csv"
            self.assertTrue(clean_csv.is_file())
            with clean_csv.open(encoding="utf-8") as fh:
                rows = list(csv.reader(fh))
            hdr = rows[0]
            self.assertIn("_cell_highlight_color", hdr)
            self.assertIn("_color_label", hdr)
            self.assertNotIn("PT-004", [r[0] for r in rows[1:]])

            # Now test --include-hidden retains PT-004 with _row_hidden=true
            out_dir_h = Path(td) / "clean_hidden"
            res_h = _run_cli(
                str(FIXTURE / "biomarker_study_raw.xlsx"),
                "--export-clean", str(out_dir_h),
                "--include-hidden",
                "--sheet", "1",
            )
            self.assertEqual(res_h.returncode, 0, res_h.stderr)
            with (out_dir_h / "biomarker_study_raw_clean.csv").open(encoding="utf-8") as fh:
                hrows = list(csv.reader(fh))
            h_idx = hrows[0].index("_row_hidden")
            pt4 = [r for r in hrows[1:] if r[0] == "PT-004"]
            self.assertEqual(len(pt4), 1)
            self.assertEqual(pt4[0][h_idx], "true")

    def test_clean_eu_csv_passes_corruption_gate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "clean"
            r_raw = _run_cli(
                str(FIXTURE / "lab_export_eu.csv"),
                "--export-clean", str(out_dir),
                "--locale", "eu",
                "--fail-on", "corruption",
            )
            self.assertEqual(r_raw.returncode, 1)

            clean_csv = out_dir / "lab_export_eu_clean.csv"
            r_clean = _run_cli(str(clean_csv), "--fail-on", "corruption")
            self.assertEqual(r_clean.returncode, 0, r_clean.stdout + r_clean.stderr)
            text = clean_csv.read_text(encoding="utf-8")
            self.assertIn("Café", text)
            self.assertIn("1234.56", text)
            self.assertNotIn("#DIV/0!", text)
            self.assertNotIn("-999", text)

    def test_string_gene_coercion_and_ragged_csv(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.csv"
            bad.write_text("gene,val\n1-Mar,10\n2-Sep,20,extra\n", encoding="utf-8")
            res = _run_cli(str(bad), "--format", "json", "--fail-on", "warning")
            self.assertEqual(res.returncode, 1)
            rep = json.loads(res.stdout)["reports"][0]
            codes = {f["code"] for f in rep["findings"]}
            self.assertIn("GENE_DATE_COERCION", codes)
            self.assertIn("RAGGED_ROW", codes)

    def test_dry_run_writes_no_files_and_cli_options(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "should_not_exist"
            receipt_file = Path(td) / "no_receipt.json"
            report_file = Path(td) / "report.md"

            res = _run_cli(
                str(FIXTURE / "lab_export_eu.csv"),
                "--export-clean", str(out_dir),
                "--receipt", str(receipt_file),
                "--output", str(report_file),
                "--format", "markdown",
                "--dry-run",
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(out_dir.exists())
            self.assertFalse(receipt_file.exists())
            self.assertTrue(report_file.is_file())
            self.assertIn("# Sheet Happens Forensic Report", report_file.read_text(encoding="utf-8"))

        self.assertEqual(_run_cli("--version").returncode, 0)
        self.assertIn("sheetfix", _run_cli("--help").stdout)
        self.assertEqual(_run_cli("--sheet", "Old_Draft_DoNotUse", str(FIXTURE / "biomarker_study_raw.xlsx")).returncode, 0)

    def test_sarif_format_output_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.csv"
            bad.write_text("gene,val\n1-Mar,10\n2-Sep,20,extra\n", encoding="utf-8")
            res = _run_cli(str(bad), "--format", "sarif")
            self.assertEqual(res.returncode, 0)
            payload = json.loads(res.stdout)
            self.assertEqual(payload.get("$schema"), "https://json.schemastore.org/sarif-2.1.0.json")
            self.assertEqual(payload.get("version"), "2.1.0")
            self.assertIn("runs", payload)
            runs = payload["runs"]
            self.assertEqual(len(runs), 1)
            driver = runs[0]["tool"]["driver"]
            self.assertEqual(driver["name"], "sheet-happens")
            results = runs[0]["results"]
            self.assertTrue(len(results) >= 2)
            rule_ids = {r["ruleId"] for r in results}
            self.assertIn("GENE_DATE_COERCION", rule_ids)
            self.assertIn("RAGGED_ROW", rule_ids)
            levels = {r["level"] for r in results}
            self.assertTrue(levels.issubset({"error", "warning", "note"}))

    def test_cli_diff_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            f1 = Path(td) / "v1.csv"
            f2 = Path(td) / "v2.csv"
            f1.write_text("gene,val\nTP53,10\n", encoding="utf-8")
            f2.write_text("gene,val\n1-Mar,10\n", encoding="utf-8")

            res_same = _run_cli("--diff", str(f1), str(f1))
            self.assertEqual(res_same.returncode, 0)
            self.assertIn("UNCHANGED", res_same.stdout)

            res_diff = _run_cli("--diff", str(f1), str(f2), "--format", "json")
            self.assertEqual(res_diff.returncode, 1)
            diff = json.loads(res_diff.stdout)
            self.assertFalse(diff["unchanged"])
            self.assertEqual(diff["newly_introduced_coercions"], 1)

    def test_ods_reader_with_minimal_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ods_path = Path(td) / "sample.ods"
            content_xml = (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
                'xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" '
                'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">\n'
                '  <office:body>\n'
                '    <office:spreadsheet>\n'
                '      <table:table table:name="GeneData">\n'
                '        <table:table-row>\n'
                '          <table:table-cell office:value-type="string"><text:p>gene</text:p></table:table-cell>\n'
                '          <table:table-cell office:value-type="string"><text:p>val</text:p></table:table-cell>\n'
                '        </table:table-row>\n'
                '        <table:table-row>\n'
                '          <table:table-cell office:value-type="string"><text:p>1-Mar</text:p></table:table-cell>\n'
                '          <table:table-cell office:value-type="float"><text:p>10</text:p></table:table-cell>\n'
                '        </table:table-row>\n'
                '      </table:table>\n'
                '    </office:spreadsheet>\n'
                '  </office:body>\n'
                '</office:document-content>'
            )
            with zipfile.ZipFile(ods_path, "w") as zf:
                zf.writestr("content.xml", content_xml)

            res = _run_cli(str(ods_path), "--format", "json")
            self.assertEqual(res.returncode, 0, res.stderr)
            rep = json.loads(res.stdout)["reports"][0]
            self.assertEqual(rep["sheets"][0]["name"], "GeneData")
            codes = {f["code"] for f in rep["findings"]}
            self.assertIn("GENE_DATE_COERCION", codes)

    def test_conditional_formatting_fill_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            xlsx_path = Path(td) / "cond_fmt.xlsx"
            workbook_xml = (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
                '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">\n'
                '  <sheets><sheet name="Data" sheetId="1" r:id="rId1"/></sheets>\n'
                '</workbook>'
            )
            styles_xml = (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
                '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">\n'
                '  <dxfs count="1">\n'
                '    <dxf>\n'
                '      <fill><patternFill patternType="solid"><fgColor rgb="FFFF0000"/></patternFill></fill>\n'
                '    </dxf>\n'
                '  </dxfs>\n'
                '</styleSheet>'
            )
            sheet_xml = (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
                '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">\n'
                '  <sheetData>\n'
                '    <row r="1"><c r="A1" t="s"><v>0</v></c></row>\n'
                '    <row r="2"><c r="A2"><v>100</v></c></row>\n'
                '  </sheetData>\n'
                '  <conditionalFormatting sqref="A2">\n'
                '    <cfRule type="cellIs" dxfId="0" priority="1"><formula>50</formula></cfRule>\n'
                '  </conditionalFormatting>\n'
                '</worksheet>'
            )
            rels_xml = (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">\n'
                '  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>\n'
                '</Relationships>'
            )

            with zipfile.ZipFile(xlsx_path, "w") as zf:
                zf.writestr("xl/workbook.xml", workbook_xml)
                zf.writestr("xl/styles.xml", styles_xml)
                zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)
                zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
                zf.writestr("xl/sharedStrings.xml", '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>Header</t></si></sst>')

            res = _run_cli(str(xlsx_path), "--format", "json")
            self.assertEqual(res.returncode, 0, res.stderr)
            rep = json.loads(res.stdout)["reports"][0]
            cond_findings = [f for f in rep["findings"] if f["code"] == "COLOR_ONLY_ENCODING" and f.get("details", {}).get("source") == "conditional"]
            self.assertEqual(len(cond_findings), 1)
            self.assertEqual(cond_findings[0]["cell"], "A2")


if __name__ == "__main__":
    unittest.main()
