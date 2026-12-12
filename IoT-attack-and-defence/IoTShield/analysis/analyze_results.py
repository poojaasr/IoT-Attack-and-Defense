"""Analyse results/attack_results.csv with pandas.

Everything here is computed from the saved CSV, so the report can be regenerated
at any time without re-running the lab:  py -m analysis.analyze_results

The CSV holds two kinds of rows per lab scenario:
  mode == "protected"  decision of the real SecurityGateway (PASS/FAIL against an expectation)
  mode == "baseline"   decision of a MODEL of an unprotected receiver (OBSERVED, no expectation)
Rows with test_id == "LIVE" come from a running gateway and have no expectation (result N/A).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import pandas as pd

from config.settings import PROJECT_ROOT

REQUIRED_COLUMNS = [
    "timestamp", "mode", "test_id", "attack_type", "expected_decision",
    "actual_decision", "result", "rejection_reason",
]
ATTACK_TYPES = ("spoofing", "tampering", "replay", "malformed_input")


class ResultsError(Exception):
    """The results CSV is missing, empty or does not have the expected columns."""


def load_results(csv_path: Path) -> pd.DataFrame:
    if not csv_path.is_file():
        raise ResultsError(f"{csv_path} not found. Run first:  py -m attacks.run_lab")
    try:
        frame = pd.read_csv(csv_path, dtype=str, keep_default_na=False)
    except (pd.errors.EmptyDataError, pd.errors.ParserError) as exc:
        raise ResultsError(f"{csv_path} is empty or unreadable ({exc}).") from exc
    missing = [name for name in REQUIRED_COLUMNS if name not in frame.columns]
    if missing:
        raise ResultsError(f"{csv_path} is missing columns: {', '.join(missing)}")
    if frame.empty:
        raise ResultsError(f"{csv_path} has no rows. Run first:  py -m attacks.run_lab")
    return frame


def reason_category(reason: str) -> str:
    """'jwt.expired_token' -> 'jwt'. Empty reasons (accepted messages) are dropped by callers."""
    return reason.split(".", 1)[0] if reason else ""


def summarise(frame: pd.DataFrame) -> dict:
    """Compute every number used in the report from the raw rows."""
    protected = frame[frame["mode"] == "protected"]
    lab = protected[protected["test_id"] != "LIVE"]
    live = protected[protected["test_id"] == "LIVE"]
    baseline = frame[frame["mode"] == "baseline"]

    rejected = lab[lab["actual_decision"] == "REJECT"]
    categories = (
        rejected["rejection_reason"].map(reason_category).value_counts().sort_index().to_dict()
    )
    reasons = rejected["rejection_reason"].value_counts().sort_index().to_dict()

    by_type = (
        lab.groupby("attack_type")["actual_decision"]
        .value_counts().unstack(fill_value=0)
        .reindex(columns=["ACCEPT", "REJECT"], fill_value=0)
    )
    results_by_type = lab.groupby("attack_type")["result"].apply(lambda s: (s == "PASS").sum()).to_dict()

    # Hostile scenarios = everything that is not a positive control and was expected to be rejected.
    hostile_ids = set(lab[lab["expected_decision"] == "REJECT"]["test_id"])
    prot_hostile = lab[lab["test_id"].isin(hostile_ids)]
    base_hostile = baseline[baseline["test_id"].isin(hostile_ids)]
    comparison = {
        "hostile_scenarios": len(hostile_ids),
        "baseline_accepted": int((base_hostile["actual_decision"] == "ACCEPT").sum()),
        "baseline_rejected": int((base_hostile["actual_decision"] == "REJECT").sum()),
        "protected_accepted": int((prot_hostile["actual_decision"] == "ACCEPT").sum()),
        "protected_rejected": int((prot_hostile["actual_decision"] == "REJECT").sum()),
        "baseline_rows_available": len(base_hostile),
    }

    return {
        "total_tests": len(lab),
        "passed": int((lab["result"] == "PASS").sum()),
        "failed": int((lab["result"] == "FAIL").sum()),
        "accepted": int((lab["actual_decision"] == "ACCEPT").sum()),
        "rejected": int((lab["actual_decision"] == "REJECT").sum()),
        "live_accepted": int((live["actual_decision"] == "ACCEPT").sum()),
        "live_rejected": int((live["actual_decision"] == "REJECT").sum()),
        "rejection_categories": categories,
        "rejection_reasons": reasons,
        "by_attack_type": by_type,
        "passed_by_type": results_by_type,
        "comparison": comparison,
        "failed_ids": lab[lab["result"] == "FAIL"]["test_id"].tolist(),
        "baseline": baseline,
        "lab": lab,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Print a summary of the lab results CSV")
    parser.add_argument("--csv", type=Path, default=PROJECT_ROOT / "results" / "attack_results.csv")
    args = parser.parse_args(argv)
    try:
        summary = summarise(load_results(args.csv))
    except ResultsError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(f"Tests executed : {summary['total_tests']}")
    print(f"Passed / Failed: {summary['passed']} / {summary['failed']}")
    print(f"Accepted / Rejected messages: {summary['accepted']} / {summary['rejected']}")
    print("Rejections by category:", summary["rejection_categories"])
    return 0 if summary["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
