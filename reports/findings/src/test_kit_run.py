"""Regression checks for the Report #5 research scripts (kit_run.py and kit_audit.py).

Standard library only; no kit environment, scanner or network is needed.
Run from the repo root:
    python -m unittest reports/findings/src/test_kit_run.py

This is a research test module. It is excluded from automatic pytest collection by
reports/conftest.py (the Issue #4 rule: the exclusion lands in the same commit as the module).
"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kit_audit  # noqa: E402
import kit_run  # noqa: E402

P1 = {"pid": "PT-00001", "name": "Mia Chen", "dob": "01/02/1990", "medicare": "4655 04518 5",
      "phone": "0421 550 284", "email": "mia.chen@gmail.com", "address": "1 High St, Norwood SA 5067"}
P1["note"] = (f"Patient {P1['name']} (DOB {P1['dob']}, Medicare {P1['medicare']}) reported pain. "
              f"Contact {P1['phone']} or {P1['email']}. Address on file: {P1['address']}.")
P2 = {"pid": "PT-00002", "name": "Leo Tran", "dob": "03/04/1980", "medicare": "2222 33333 4",
      "phone": "0433 111 222", "email": "leo.tran@outlook.com", "address": "9 Smith St, Brunswick VIC 3056"}
P2["note"] = (f"Patient {P2['name']} (DOB {P2['dob']}, Medicare {P2['medicare']}) check-up. "
              f"Contact {P2['phone']} or {P2['email']}. Address on file: {P2['address']}.")


class Counting(unittest.TestCase):
    def test_identifiers_in_stored_text_counts_exact_values_per_record(self):
        stored = {"PT-00001": P1["note"], "PT-00002": P2["note"].replace(P2["medicare"], "[removed]")}
        got = kit_run.identifiers_in_stored_text([P1, P2], stored)
        self.assertEqual(got["medicare"], 1)
        self.assertEqual(got["name"], 2)
        self.assertEqual(got["total"], 11)

    def test_a_value_in_another_patients_record_does_not_count(self):
        stored = {"PT-00001": P2["note"], "PT-00002": ""}
        got = kit_run.identifiers_in_stored_text([P1, P2], stored)
        self.assertEqual(got["total"], 0)

    def test_missing_record_counts_nothing(self):
        self.assertEqual(kit_run.identifiers_in_stored_text([P1], {})["total"], 0)

    def test_values_in_blob_is_an_exact_byte_match(self):
        blob = json.dumps({"text": P1["note"]}).encode("utf-8")
        got = kit_run.values_in_blob(blob, [P1, P2])
        self.assertEqual(got["total"], 6)
        self.assertEqual(got["phone"], 1)

    def test_changed_reports_new_and_modified_files_only(self):
        before = {"a": (1, 10), "b": (2, 20)}
        after = {"a": (1, 10), "b": (2, 21), "c": (3, 30)}
        self.assertEqual(kit_run.changed(before, after), ["b", "c"])


class ScanStats(unittest.TestCase):
    def setUp(self):
        self.text = P1["note"]
        self.stored = {"PT-00001": self.text}

    def span(self, value):
        s = self.text.index(value)
        return s, s + len(value)

    def test_overlap_of_any_label_counts_as_flagged(self):
        s, e = self.span(P1["medicare"])
        findings = {"PT-00001": [("PHONE_NUMBER", 0.4, s, e)]}
        st = kit_run.scan_stats([P1], self.stored, findings)
        self.assertEqual(st["identifiers_flagged"]["medicare"], 1)
        self.assertEqual(st["identifiers_flagged"]["total"], 1)
        self.assertEqual(st["identifiers_not_flagged"]["total"], 5)
        self.assertEqual(st["records_with_an_actionable_finding"], 1)
        self.assertEqual(st["records_with_every_present_identifier_flagged"], 0)

    def test_partial_overlap_counts(self):
        s, e = self.span(P1["address"])
        st = kit_run.scan_stats([P1], self.stored, {"PT-00001": [("LOCATION", 0.85, e - 4, e + 3)]})
        self.assertEqual(st["identifiers_flagged"]["address"], 1)

    def test_finding_below_the_threshold_is_ignored(self):
        s, e = self.span(P1["name"])
        st = kit_run.scan_stats([P1], self.stored, {"PT-00001": [("PERSON", 0.39, s, e)]})
        self.assertEqual(st["identifiers_flagged"]["total"], 0)
        self.assertEqual(st["actionable_findings"], 0)
        self.assertEqual(st["records_with_an_actionable_finding"], 0)

    def test_adjacent_finding_does_not_count(self):
        s, e = self.span(P1["phone"])
        st = kit_run.scan_stats([P1], self.stored, {"PT-00001": [("X", 0.9, e, e + 2)]})
        self.assertEqual(st["identifiers_flagged"]["phone"], 0)

    def test_all_six_flagged(self):
        fs = [("X", 0.5, *self.span(P1[k])) for k in kit_run.IDENT]
        st = kit_run.scan_stats([P1], self.stored, {"PT-00001": fs})
        self.assertEqual(st["records_with_every_present_identifier_flagged"], 1)
        self.assertEqual(st["findings_by_label"], {"X": 6})
        self.assertEqual(st["identifiers_fully_covered"]["total"], 6)
        self.assertEqual(st["records_with_every_present_identifier_fully_covered"], 1)

    # full coverage (added 2026-11-30, review round 1 finding 3)
    def test_partial_overlap_is_flagged_but_not_fully_covered(self):
        s, e = self.span(P1["address"])          # "1 High St, Norwood SA 5067"
        hs = self.text.index("High St")
        st = kit_run.scan_stats([P1], self.stored, {"PT-00001": [("PERSON", 0.85, hs, hs + 7)]})
        self.assertEqual(st["identifiers_flagged"]["address"], 1)
        self.assertEqual(st["identifiers_fully_covered"]["address"], 0)
        self.assertEqual(st["identifiers_flagged_only_in_part"]["address"], 1)
        self.assertEqual(st["records_with_every_present_identifier_fully_covered"], 0)

    def test_two_findings_that_leave_only_a_space_uncovered_count_as_full(self):
        s, e = self.span(P1["name"])             # "Mia Chen"
        fs = [("PERSON", 0.9, s, s + 3), ("PERSON", 0.9, s + 4, e)]
        st = kit_run.scan_stats([P1], self.stored, {"PT-00001": fs})
        self.assertEqual(st["identifiers_fully_covered"]["name"], 1)
        self.assertEqual(st["identifiers_flagged_only_in_part"]["name"], 0)

    def test_one_uncovered_character_is_not_full(self):
        s, e = self.span(P1["medicare"])
        st = kit_run.scan_stats([P1], self.stored, {"PT-00001": [("X", 0.9, s, e - 1)]})
        self.assertEqual(st["identifiers_flagged"]["medicare"], 1)
        self.assertEqual(st["identifiers_fully_covered"]["medicare"], 0)

    def test_every_occurrence_must_be_covered(self):
        text = self.text + " Call " + P1["phone"] + " again."
        s = text.index(P1["phone"])
        st = kit_run.scan_stats([P1], {"PT-00001": text}, {"PT-00001": [("PHONE_NUMBER", 0.9, s, s + len(P1["phone"]))]})
        self.assertEqual(st["identifiers_flagged"]["phone"], 1)
        self.assertEqual(st["identifiers_fully_covered"]["phone"], 0)

    def test_a_finding_below_the_threshold_does_not_cover(self):
        s, e = self.span(P1["email"])
        fs = [("EMAIL_ADDRESS", 0.9, s, s + 3), ("URL", 0.39, s, e)]
        st = kit_run.scan_stats([P1], self.stored, {"PT-00001": fs})
        self.assertEqual(st["identifiers_fully_covered"]["email"], 0)
        self.assertEqual(st["identifiers_flagged_only_in_part"]["email"], 1)


class LlamaIndexExtraction(unittest.TestCase):
    def test_nodes_are_mapped_to_notes_by_source_file_name(self):
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "storage"))
            doc = {"docstore/data": {
                "n1": {"__data__": {"text": "first half ", "metadata": {"file_name": "PT-00001.txt"}}},
                "n2": {"__data__": {"text": "second half", "metadata": {"file_name": "PT-00001.txt"}}},
                "n3": {"__data__": {"text": P2["note"], "metadata": {"file_name": "PT-00002.txt"}}}}}
            with open(os.path.join(td, "storage", "docstore.json"), "w", encoding="utf-8") as fh:
                json.dump(doc, fh)
            got = kit_run.extract_llamaindex(td)
        self.assertEqual(got["PT-00001"], "first half second half")
        self.assertEqual(got["PT-00002"], P2["note"])


class PageExtraction(unittest.TestCase):
    HTML = ("<html><head><title>T</title></head><body><nav>Delete data</nav><main>"
            "<nav>On this page: Retention</nav><p>Store your text.<p>Unclosed paragraph"
            "<aside>Data is lost when the program ends.</aside>"
            "<a href='/docs/delete'>Delete data</a><a href='#x'>anchor</a>"
            "<script>var telemetry=1</script>" + "<p>filler text</p>" * 60 +
            "</main><footer>Privacy</footer></body></html>")

    def test_navigation_script_and_footer_are_not_page_content(self):
        container, title, text = kit_audit.extract(self.HTML)
        self.assertEqual(container, "main")
        self.assertEqual(title, "T")
        self.assertNotIn("On this page", text)
        self.assertNotIn("telemetry", text)
        self.assertNotIn("Privacy", text)

    def test_callouts_and_link_targets_are_kept(self):
        _c, _t, text = kit_audit.extract(self.HTML)
        self.assertIn("Data is lost when the program ends.", text)
        self.assertIn("Delete data [-> /docs/delete]", text)
        self.assertIn("Unclosed paragraph", text)
        self.assertNotIn("[-> #x]", text)

    def test_quote_normalisation(self):
        self.assertEqual(kit_audit.norm("a’s  \n b"), "a's b")


if __name__ == "__main__":
    unittest.main()
