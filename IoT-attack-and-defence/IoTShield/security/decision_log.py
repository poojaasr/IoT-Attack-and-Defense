"""Structured decision logging: JSON lines in gateway.log + rows in a CSV file.

Only controlled values are written (reason codes, validated ids/counters,
sanitised text). Secrets, passwords and tokens never reach this module.
"""
from __future__ import annotations

import csv
import json
import threading
from pathlib import Path

from security.telemetry import iso_utc, safe_text, utc_now

ACCEPT = "ACCEPT"
REJECT = "REJECT"

CSV_FIELDS = [
    "timestamp",
    "mode",
    "test_id",
    "attack_type",
    "device_id",
    "counter",
    "expected_decision",
    "expected_reason",
    "actual_decision",
    "result",
    "rejection_reason",
    "stage",
    "control_tested",
]


def evaluate_result(mode: str, expected_decision: str, expected_reason: str, decision: str, reason: str) -> str:
    """PASS/FAIL when an expectation exists, OBSERVED for baseline probes, else N/A."""
    if expected_decision:
        reason_ok = not expected_reason or reason == expected_reason
        return "PASS" if decision == expected_decision and reason_ok else "FAIL"
    return "OBSERVED" if mode == "baseline" else "N/A"


class DecisionLogger:
    """Thread-safe writer for gateway.log (JSON lines) and the results CSV."""

    def __init__(self, log_path: Path | str, csv_path: Path | str, echo: bool = False) -> None:
        self.log_path = Path(log_path)
        self.csv_path = Path(csv_path)
        self.echo = echo
        self._lock = threading.Lock()
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.csv_path.parent.mkdir(parents=True, exist_ok=True)

    def record(
        self,
        *,
        decision: str,
        reason: str = "",
        stage: str = "",
        device_id: object = None,
        counter: object = None,
        detail: str = "",
        mode: str = "protected",
        test_id: str = "LIVE",
        attack_type: str = "live_traffic",
        expected_decision: str = "",
        expected_reason: str = "",
        control_tested: str = "",
    ) -> str:
        """Write one decision to both outputs and return the PASS/FAIL/N/A result."""
        result = evaluate_result(mode, expected_decision, expected_reason, decision, reason)
        device_text = safe_text(device_id, 64) if isinstance(device_id, str) else ""
        counter_text = str(counter) if isinstance(counter, int) and not isinstance(counter, bool) else ""
        timestamp = iso_utc(utc_now()).replace("+00:00", "Z")
        log_record = {
            "ts": timestamp,
            "mode": mode,
            "test_id": test_id,
            "device_id": device_text or None,
            "counter": int(counter_text) if counter_text else None,
            "decision": decision,
            "reason": reason or None,
            "stage": stage,
            "detail": safe_text(detail, 120) or None,
        }
        row = {
            "timestamp": timestamp,
            "mode": mode,
            "test_id": test_id,
            "attack_type": attack_type,
            "device_id": device_text,
            "counter": counter_text,
            "expected_decision": expected_decision,
            "expected_reason": expected_reason,
            "actual_decision": decision,
            "result": result,
            "rejection_reason": reason,
            "stage": stage,
            "control_tested": control_tested,
        }
        with self._lock:
            with self.log_path.open("a", encoding="utf-8") as log_file:
                log_file.write(json.dumps(log_record) + "\n")
            write_header = not self.csv_path.exists() or self.csv_path.stat().st_size == 0
            with self.csv_path.open("a", encoding="utf-8", newline="") as csv_file:
                writer = csv.DictWriter(csv_file, fieldnames=CSV_FIELDS)
                if write_header:
                    writer.writeheader()
                writer.writerow(row)
        if self.echo:
            suffix = f" ({reason})" if reason else ""
            print(f"[gateway] {decision}{suffix} device={device_text or '-'} counter={counter_text or '-'}")
        return result
