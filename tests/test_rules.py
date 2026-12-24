import json
import os
import tempfile
import unittest
from pathlib import Path

from lqa.cli import EXIT_CLEAN, EXIT_FINDINGS, EXIT_INPUT_ERROR, main
from lqa.query import parse
from lqa.rules import (
    Entry,
    Ingest,
    estimate_scan_gb,
    lint,
    lint_entry,
    load_entries,
    parse_window,
)

HERE = Path(__file__).resolve().parent.parent
INGEST = Ingest(default_gb_per_day=4.0, sources={"OCI VCN Flow Logs": 12.5})


def entry(name="q", query="'Log Source' = 'OCI VCN Flow Logs' | stats count()", window="24h"):
    return Entry(name=name, query=parse(query), time_range=window)


def codes(entry_item, ingest=INGEST, budget=250.0):
    return sorted(finding.code for finding in lint_entry(entry_item, ingest, budget))


class WindowTests(unittest.TestCase):
    def test_hours_minutes_and_days(self):
        self.assertEqual(parse_window("24h"), 24.0)
        self.assertEqual(parse_window("90m"), 1.5)
        self.assertEqual(parse_window("7d"), 168.0)

    def test_all_and_empty_mean_unbounded(self):
        self.assertIsNone(parse_window("all"))
        self.assertIsNone(parse_window(""))
        self.assertIsNone(parse_window(None))

    def test_case_and_spacing_are_forgiven(self):
        self.assertEqual(parse_window(" 7 D "), 168.0)

    def test_an_unknown_unit_is_refused(self):
        with self.assertRaises(ValueError):
            parse_window("2 weeks")

    def test_a_zero_window_is_refused(self):
        with self.assertRaises(ValueError):
            parse_window("0h")


class EstimateTests(unittest.TestCase):
    def test_a_named_source_uses_its_rate(self):
        query = parse("'Log Source' = 'OCI VCN Flow Logs'")
        self.assertEqual(estimate_scan_gb(query, 24.0, INGEST), 12.5)

    def test_two_sources_add_up(self):
        ingest = Ingest(default_gb_per_day=1.0, sources={"a": 2.0, "b": 3.0})
        query = parse("'Log Source' = 'a' or 'Log Source' = 'b'")
        self.assertEqual(estimate_scan_gb(query, 24.0, ingest), 5.0)

    def test_an_unnamed_source_uses_the_default(self):
        query = parse("'Severity' = 'High'")
        self.assertEqual(estimate_scan_gb(query, 12.0, INGEST), 2.0)

    def test_an_unbounded_window_has_no_estimate(self):
        self.assertIsNone(estimate_scan_gb(parse("'Log Source' = 'a'"), None, INGEST))


class IngestFileTests(unittest.TestCase):
    def test_reads_rates_from_a_file(self):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump({"default_gb_per_day": 1.5, "sources": {"a": 2.5}}, handle)
        handle.close()
        try:
            ingest = Ingest.from_file(handle.name)
        finally:
            os.unlink(handle.name)
        self.assertEqual(ingest.default_gb_per_day, 1.5)
        self.assertEqual(ingest.rate_for("a"), 2.5)
        self.assertEqual(ingest.rate_for("unknown"), 1.5)

    def test_a_zero_default_is_refused(self):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump({"default_gb_per_day": 0}, handle)
        handle.close()
        try:
            with self.assertRaises(ValueError):
                Ingest.from_file(handle.name)
        finally:
            os.unlink(handle.name)


class RuleTests(unittest.TestCase):
    def test_a_good_query_has_no_findings(self):
        self.assertEqual(codes(entry()), [])

    def test_lqa001_when_the_log_source_is_not_filtered(self):
        self.assertIn("LQA001", codes(entry(query="'Severity' = 'High' | stats count()")))

    def test_lqa002_for_an_unbounded_window(self):
        self.assertIn("LQA002", codes(entry(window="all")))

    def test_lqa003_for_select_all_with_no_command(self):
        self.assertEqual(codes(entry(query="*", window="24h")), ["LQA001", "LQA003"])

    def test_lqa004_when_head_runs_before_a_sort(self):
        query = "'Log Source' = 'a' | stats count() as n by 'Action' | head 10"
        self.assertIn("LQA004", codes(entry(query=query)))

    def test_head_after_a_sort_is_fine(self):
        query = "'Log Source' = 'a' | stats count() as n by 'Action' | sort -n | head 10"
        self.assertNotIn("LQA004", codes(entry(query=query)))

    def test_lqa005_for_an_unknown_command(self):
        query = "'Log Source' = 'a' | stats count() | sorrt -hits"
        self.assertIn("LQA005", codes(entry(query=query)))

    def test_lqa006_for_a_wide_window_with_no_aggregation(self):
        self.assertIn("LQA006", codes(entry(query="'Log Source' = 'a' | head 5", window="30d")))

    def test_a_wide_window_with_stats_is_fine(self):
        self.assertNotIn("LQA006", codes(entry(query="'Log Source' = 'a' | stats count()", window="30d")))

    def test_lqa007_when_stats_groups_by_free_text(self):
        query = "'Log Source' = 'a' | stats count() as n by 'Message'"
        self.assertIn("LQA007", codes(entry(query=query)))

    def test_grouping_by_an_address_is_not_flagged(self):
        query = "'Log Source' = 'a' | stats count() as n by 'Source IP'"
        self.assertNotIn("LQA007", codes(entry(query=query)))

    def test_lqa008_when_the_estimate_breaks_the_budget(self):
        found = codes(entry(query="'Log Source' = 'OCI VCN Flow Logs'", window="90d"), budget=250.0)
        self.assertIn("LQA008", found)

    def test_a_small_window_stays_inside_the_budget(self):
        self.assertNotIn("LQA008", codes(entry(window="24h"), budget=250.0))

    def test_lqa009_for_a_repeated_query(self):
        first = entry(name="first")
        second = entry(name="second")
        report = lint([first, second], ingest=INGEST)
        duplicates = [item for item in report.findings if item.code == "LQA009"]
        self.assertEqual(len(duplicates), 1)
        self.assertEqual(duplicates[0].query, "second")
        self.assertIn("first", duplicates[0].message)


class CatalogueTests(unittest.TestCase):
    def test_a_missing_key_is_refused(self):
        with self.assertRaises(ValueError):
            load_entries([{"name": "x", "query": "*"}])

    def test_duplicate_names_are_refused(self):
        item = {"name": "same", "query": "'a' = 1", "time_range": "24h"}
        with self.assertRaisesRegex(ValueError, "duplicate query names"):
            load_entries([item, dict(item)])

    def test_an_empty_catalogue_is_refused(self):
        with self.assertRaises(ValueError):
            load_entries([])

    def test_a_budget_of_zero_is_refused(self):
        with self.assertRaises(ValueError):
            lint([entry()], ingest=INGEST, budget_gb=0)

    def test_findings_are_sorted_by_severity(self):
        report = lint(
            [
                entry(name="low", query="'Log Source' = 'a' | stats count() as n by 'Message'"),
                entry(name="high", query="*", window="all"),
            ],
            ingest=INGEST,
        )
        self.assertEqual(report.findings[0].severity, "high")

    def test_counts_and_filtering(self):
        report = lint([entry(name="bad", query="*", window="all")], ingest=INGEST)
        self.assertGreaterEqual(report.counts["high"], 2)
        self.assertEqual(report.counts["low"], 0)
        self.assertTrue(report.at_or_above("high"))

    def test_the_report_serialises(self):
        report = lint([entry(name="bad", query="*", window="all")], ingest=INGEST)
        payload = report.as_dict()
        self.assertEqual(payload["entries"], 1)
        self.assertIsNone(payload["estimates"]["bad"])
        self.assertEqual(payload["findings"][0]["severity"], "high")

    def test_every_entry_gets_an_estimate(self):
        report = lint([entry(name="a"), entry(name="b", window="all")], ingest=INGEST)
        self.assertEqual(report.estimates["a"], 12.5)
        self.assertIsNone(report.estimates["b"])


class CliTests(unittest.TestCase):
    def test_the_sample_catalogue_reports_findings(self):
        code = main(
            [
                str(HERE / "samples" / "queries.json"),
                "--ingest",
                str(HERE / "samples" / "ingest.json"),
                "--fail-on",
                "high",
            ]
        )
        self.assertEqual(code, EXIT_FINDINGS)

    def test_without_fail_on_the_exit_code_is_zero(self):
        code = main([str(HERE / "samples" / "queries.json"), "--json"])
        self.assertEqual(code, EXIT_CLEAN)

    def test_a_missing_catalogue_is_an_input_error(self):
        self.assertEqual(main([str(HERE / "samples" / "nope.json")]), EXIT_INPUT_ERROR)

    def test_a_catalogue_with_a_bad_window_is_an_input_error(self):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump([{"name": "x", "query": "'a' = 1", "time_range": "soon"}], handle)
        handle.close()
        try:
            self.assertEqual(main([handle.name]), EXIT_INPUT_ERROR)
        finally:
            os.unlink(handle.name)


if __name__ == "__main__":
    unittest.main()
