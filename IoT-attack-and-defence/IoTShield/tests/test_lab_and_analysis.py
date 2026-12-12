"""The controlled lab and the pandas analysis run end-to-end without a broker."""
from __future__ import annotations

import pandas as pd
import pytest

from analysis import analyze_results, generate_report
from attacks import run_lab


@pytest.fixture()
def lab_csv(tmp_path):
    csv_path, log_path = tmp_path / "attack_results.csv", tmp_path / "gateway.log"
    assert run_lab.run(csv_path, log_path, quiet=True) == 0
    return csv_path


def test_every_lab_scenario_behaves_as_expected(lab_csv):
    frame = pd.read_csv(lab_csv, dtype=str, keep_default_na=False)
    protected = frame[frame["mode"] == "protected"]
    assert len(protected) >= 30
    assert (protected["result"] == "PASS").all(), protected[protected["result"] != "PASS"]["test_id"].tolist()


def test_lab_covers_spoofing_tampering_and_replay(lab_csv):
    frame = pd.read_csv(lab_csv, dtype=str, keep_default_na=False)
    assert {"spoofing", "tampering", "replay", "malformed_input", "control"} <= set(frame["attack_type"])


def test_lab_rows_carry_all_required_fields(lab_csv):
    frame = pd.read_csv(lab_csv, dtype=str, keep_default_na=False)
    for column in ("timestamp", "test_id", "attack_type", "expected_decision", "actual_decision",
                   "result", "rejection_reason"):
        assert column in frame.columns


def test_summary_numbers_are_consistent(lab_csv):
    summary = analyze_results.summarise(analyze_results.load_results(lab_csv))
    assert summary["total_tests"] == summary["passed"] + summary["failed"] == summary["accepted"] + summary["rejected"]
    assert summary["failed"] == 0
    assert sum(summary["rejection_categories"].values()) == summary["rejected"]
    comparison = summary["comparison"]
    assert comparison["protected_accepted"] == 0
    assert comparison["baseline_accepted"] > comparison["protected_accepted"]


def test_failed_expectation_is_counted_as_failure(lab_csv):
    frame = pd.read_csv(lab_csv, dtype=str, keep_default_na=False)
    first_protected = frame.index[frame["mode"] == "protected"][0]
    frame.loc[first_protected, ["actual_decision", "result"]] = ["REJECT", "FAIL"]
    frame.to_csv(lab_csv, index=False)
    summary = analyze_results.summarise(analyze_results.load_results(lab_csv))
    assert summary["failed"] == 1 and summary["failed_ids"] == ["C-01"]
    assert generate_report.main(["--csv", str(lab_csv)]) == 1  # failure is visible in the exit code


def test_report_and_chart_are_generated(lab_csv, tmp_path):
    out = tmp_path / "out"
    assert generate_report.main(["--csv", str(lab_csv), "--out", str(out)]) == 0
    report = (out / "summary_report.md").read_text(encoding="utf-8")
    for heading in ("Total tests executed", "Rejection reasons grouped by category",
                    "Baseline vs protected", "Known limitations"):
        assert heading in report
    assert (out / "accepted_vs_rejected.png").read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"


def test_analysis_reports_missing_or_empty_csv(tmp_path, capsys):
    assert analyze_results.main(["--csv", str(tmp_path / "nope.csv")]) == 1
    assert "run first" in capsys.readouterr().err.lower()
    empty = tmp_path / "empty.csv"
    empty.write_text("", encoding="utf-8")
    assert generate_report.main(["--csv", str(empty)]) == 1


def test_append_mode_keeps_existing_rows(tmp_path):
    csv_path, log_path = tmp_path / "r.csv", tmp_path / "g.log"
    run_lab.run(csv_path, log_path, quiet=True)
    before = len(pd.read_csv(csv_path))
    run_lab.run(csv_path, log_path, append=True, quiet=True)
    assert len(pd.read_csv(csv_path)) == 2 * before
