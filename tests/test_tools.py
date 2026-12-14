"""Run the evaluation commands without the test runner's module search path."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from project_layout import ROOT, SAMPLES, SCHEMAS


def run_tool(script, *args):
    return subprocess.run(
        [sys.executable, "-E", "-B", ROOT / "tools" / script, *args],
        cwd=ROOT, capture_output=True, text=True, timeout=30,
    )


class EvaluationCommands(unittest.TestCase):
    def test_backtest_help_is_a_successful_offline_command(self):
        result = run_tool("backtest.py", "--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("backtests/critical-kev.json", result.stdout)
        self.assertNotIn("--critical-kev", result.stdout)
        self.assertIn("comparison feeds", result.stdout)

    def test_source_report_refuses_an_abbreviated_trial_switch(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "comparison.md"
            result = run_tool("source_report.py", SAMPLES / "stack.json", "--include", "--out", output)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("--include", result.stderr)
            self.assertFalse(output.exists())

    def test_archive_argument_is_relative_to_working_directory(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "config" / "archives").mkdir(parents=True)
            settings = {"products_path": str(SAMPLES / "products.json"),
                        "rules_path": str(SAMPLES / "rules.json"), "include_default_sources": False}
            (root / "config" / "stack.json").write_text(json.dumps(settings))
            result = subprocess.run(
                [sys.executable, "-E", "-B", ROOT / "tools" / "source_report.py", "config/stack.json",
                 "--archives", "config/archives", "--out", "comparison.md"],
                cwd=root, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("0 enabled inputs", (root / "comparison.md").read_text(encoding="utf8"))

    def test_observed_replay_reports_missing_history_instead_of_zero_alerts(self):
        with tempfile.TemporaryDirectory() as folder:
            scenario = Path(folder) / "scenario.json"
            scenario.write_text(json.dumps({"stack_path": str(SAMPLES / "stack.json")}), encoding="utf8")
            result = run_tool("backtest.py", scenario, "--observed")
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("Local observation history unavailable", result.stdout)

    def test_source_report_distinguishes_missing_data_from_zero_failures(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "comparison.md"
            result = run_tool("source_report.py", SAMPLES / "stack.json", "--out", output)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = output.read_text(encoding="utf8")
            self.assertIn("CVE comparison unavailable", report)
            self.assertIn("Historical failure rates are unknown", report)

    def test_source_report_creates_a_missing_report_folder(self):
        # A fresh checkout has no reports folder; the default --out points into it.
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "reports" / "comparison.md"
            result = run_tool("source_report.py", SAMPLES / "stack.json", "--out", output)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("CVE comparison unavailable", output.read_text(encoding="utf8"))

    def test_backtest_report_is_written_into_a_missing_folder(self):
        import backtest
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "reports" / "nested" / "report.md"
            backtest.save_report(output, "# Result\n")
            self.assertEqual(output.read_text(encoding="utf8"), "# Result\n")


class OfflineDefinitions(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.definition = self.root / "custom.json"
        self.write("stack.json", {
            "products_path": str(SAMPLES / "products.json"), "rules_path": str(SAMPLES / "rules.json"),
            "run": ["Windows"], "include_default_sources": False,
            "sources": {"bulletins": {"type": "cisa", "url": "https://example.test/feed"}}})
        self.window = {"start": "2026-01-01", "end": "2026-01-10"}
        self.vid = "CVE-2026-1111"
        self.catalog = [{"cveID": self.vid, "dateAdded": "2026-01-04",
                         "vendorProject": "Microsoft", "product": "Windows"}]
        self.cohort = dict(mode="cohort", title="January", stack_path="stack.json", sample_path="batch.json")
        self.write("batch.json", dict(self.window, urgent="act_now", inputs={"bulletins": self.catalog},
            cases=[{"id": self.vid, "product": "Windows", "listed": "2026-01-05"}]))

    def write(self, name, data):
        (self.root / name).write_text(json.dumps(data), encoding="utf8")

    def invoke(self, definition, *flags):
        self.write(self.definition.name, definition)
        return run_tool("backtest.py", self.definition, *flags)

    def test_custom_cohort_uses_relative_files_and_local_exclusions(self):
        result = self.invoke(self.cohort)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("January", result.stdout)
        self.assertIn("1 cases. Earlier 1", result.stdout)
        self.assertIn("Urgent by listing 1/1", result.stdout)
        missing = self.invoke(self.cohort, "--exclude-source=bulletins")
        self.assertEqual(missing.returncode, 1, missing.stdout)
        self.assertIn("silent 1", missing.stdout)
        self.assertIn("Urgent by listing 0/1", missing.stdout)

    def test_regression_reports_both_suites_and_fails_on_missed_disclosure(self):
        self.write("warnings.json", dict(self.window, items=[], catalog=self.catalog,
                   targets={"act_now": [self.vid]}, early={self.vid: "2026-01-04"}))
        self.write("disclosures.json", dict(self.window, sources={}, cases=[
            {"id": self.vid, "expected": "act_now", "set": "vendor", "date": "2026-01-05"}]))
        result = self.invoke(dict(mode="regression", stack_path="stack.json",
                                  sample_path="warnings.json", disclosures_path="disclosures.json"))
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("First warning dates 1/1", result.stdout)
        self.assertIn("vendor passed 0/1", result.stdout)

    def test_bad_definitions_and_incompatible_options_fail_explicitly(self):
        for override, flags, message in [
            ({"mode": "cohrtt"}, [], "mode"),
            ({"sample_path": ""}, [], "sample_path"),
            ({"run": None}, [], "run"),
            ({"sampl_path": "oops"}, [], "sampl_path"),
            ({"mode": "regression"}, [], "disclosures_path"),
            ({}, ["--refresh"], "--refresh"),
            ({}, ["--observed"], "--observed"),
            ({}, ["--exclude-source=unknown"], "unknown"),
        ]:
            with self.subTest(override=override, flags=flags):
                result = self.invoke({**self.cohort, **override}, *flags)
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertIn(message, result.stdout)
                self.assertNotIn("Traceback", result.stderr)

    def test_incomplete_offline_definition_cannot_fall_through_to_history_replay(self):
        del self.cohort["mode"]
        result = self.invoke(self.cohort, "--observed")
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("mode", result.stdout)

    def test_empty_evidence_cannot_be_reported_as_an_ordinary_miss(self):
        self.write("batch.json", dict(self.window, urgent="act_now", inputs={},
            cases=[{"id": self.vid, "product": "Windows", "listed": "2026-01-05"}]))
        result = self.invoke(self.cohort)
        self.assertEqual(result.returncode, 2)
        self.assertIn("inputs", result.stdout)
        self.assertNotIn("silent 1", result.stdout)

    def test_benchmark_schema_and_help_describe_the_same_inputs(self):
        help_text = run_tool("backtest.py", "--help").stdout
        schema = SCHEMAS / "benchmark.schema.json"
        self.assertTrue(schema.exists(), "offline definitions need a schema")
        fields = json.loads(schema.read_text(encoding="utf8"))["properties"]
        for word in ("stack_path", "sample_path", "disclosures_path", "title", "run", "mode"):
            self.assertIn(word, fields)
            self.assertIn(word, help_text)
        self.assertEqual(set(fields["mode"]["enum"]), {"cohort", "regression"})
