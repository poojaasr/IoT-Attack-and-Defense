"""Build results/summary_report.md and results/accepted_vs_rejected.png from the results CSV.

Usage (project root):  py -m analysis.generate_report
Only numbers present in the CSV are reported; nothing is estimated or invented.
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # no display needed; works on any machine
import matplotlib.pyplot as plt  # noqa: E402

from analysis.analyze_results import ATTACK_TYPES, ResultsError, load_results, summarise  # noqa: E402
from config.settings import PROJECT_ROOT  # noqa: E402

ACCEPT_COLOR = "#2a7fba"  # blue / orange pair: distinguishable with common colour-vision deficiencies
REJECT_COLOR = "#d9822b"

LIMITATIONS = [
    "The lab runs in-process with throw-away random keys; it is evidence about the gateway's validation "
    "logic, not about a deployed broker, network or device.",
    "The 'baseline' column comes from a model of an unprotected receiver (any well-formed JSON with numeric "
    "readings is accepted). It illustrates the missing controls; it is not a measurement of a real system.",
    "JWT (HS256) and HMAC use shared secrets: anyone holding them can impersonate any device. Production "
    "systems need per-device credentials or certificates.",
    "Replay counters are in-memory by default; a gateway restart forgets them unless REPLAY_STATE_FILE is set.",
    "Rejections are counted per message. Resource-exhaustion (denial of service) protection is out of scope.",
    "Anyone who may publish directly to the verified topic bypasses the gateway; broker ACLs must prevent that.",
]


def make_chart(summary: dict, out_path: Path) -> None:
    by_type = summary["by_attack_type"]
    order = [name for name in ("control",) + ATTACK_TYPES if name in by_type.index]
    order += [name for name in by_type.index if name not in order]
    comparison = summary["comparison"]

    fig, (left, right) = plt.subplots(1, 2, figsize=(12, 5), gridspec_kw={"width_ratios": [2, 1]})
    positions = range(len(order))
    width = 0.38
    accepted = [int(by_type.loc[name, "ACCEPT"]) for name in order]
    rejected = [int(by_type.loc[name, "REJECT"]) for name in order]
    bars_a = left.bar([p - width / 2 for p in positions], accepted, width, label="Accepted", color=ACCEPT_COLOR)
    bars_r = left.bar([p + width / 2 for p in positions], rejected, width, label="Rejected", color=REJECT_COLOR)
    for bars in (bars_a, bars_r):
        left.bar_label(bars, padding=2, fontsize=9)
    left.set_xticks(list(positions), [name.replace("_", " ") for name in order])
    left.set_ylabel("Messages")
    left.set_title("Protected gateway decisions by scenario group")
    left.legend(frameon=False)

    labels = ["Baseline\n(no JWT/HMAC/counter)", "Protected\n(IoTShield gateway)"]
    values = [comparison["baseline_accepted"], comparison["protected_accepted"]]
    bars = right.bar(labels, values, color=[REJECT_COLOR, ACCEPT_COLOR], width=0.55)
    right.bar_label(bars, padding=2, fontsize=10)
    right.set_ylim(0, max(comparison["hostile_scenarios"], max(values, default=0)) * 1.15 or 1)
    right.set_ylabel("Hostile messages accepted")
    right.set_title(f"Of {comparison['hostile_scenarios']} hostile messages")

    for axis in (left, right):
        axis.spines[["top", "right"]].set_visible(False)
    fig.suptitle(
        f"IoTShield lab: {summary['passed']}/{summary['total_tests']} scenarios behaved as expected", fontsize=13
    )
    fig.tight_layout()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def build_markdown(summary: dict, csv_path: Path) -> str:
    c = summary["comparison"]
    lines = [
        "# IoTShield lab report",
        "",
        f"Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')} UTC from `{csv_path.name}`.",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Total tests executed | {summary['total_tests']} |",
        f"| Passed | {summary['passed']} |",
        f"| Failed | {summary['failed']} |",
        f"| Messages accepted | {summary['accepted']} |",
        f"| Messages rejected | {summary['rejected']} |",
    ]
    if summary["live_accepted"] or summary["live_rejected"]:
        lines.append(f"| Live gateway traffic (accepted / rejected, no expectation) | "
                     f"{summary['live_accepted']} / {summary['live_rejected']} |")
    lines += ["", "A test PASSES when the gateway's decision AND rejection reason equal the expectation.", ""]
    if summary["failed_ids"]:
        lines += [f"**Failed tests:** {', '.join(summary['failed_ids'])}", ""]

    lines += ["## Results by scenario group", "", "| Group | Accepted | Rejected | Passed |", "|---|---|---|---|"]
    by_type = summary["by_attack_type"]
    lab = summary["lab"]
    for name in by_type.index:
        total = int((lab["attack_type"] == name).sum())
        lines.append(f"| {name} | {by_type.loc[name, 'ACCEPT']} | {by_type.loc[name, 'REJECT']} | "
                     f"{summary['passed_by_type'].get(name, 0)}/{total} |")

    lines += ["", "## Rejection reasons grouped by category", "", "| Category | Count |", "|---|---|"]
    lines += [f"| {name} | {count} |" for name, count in summary["rejection_categories"].items()] or ["| - | 0 |"]
    lines += ["", "| Reason | Count |", "|---|---|"]
    lines += [f"| `{name}` | {count} |" for name, count in summary["rejection_reasons"].items()] or ["| - | 0 |"]

    lines += ["", "## Baseline vs protected", ""]
    if c["baseline_rows_available"]:
        lines += [
            f"The same {c['hostile_scenarios']} hostile messages (spoofed, tampered, replayed, malformed) were "
            "shown to the protected gateway and to a model of an unprotected receiver.",
            "",
            "| Receiver | Hostile messages accepted | Hostile messages rejected |",
            "|---|---|---|",
            f"| Baseline (no JWT, HMAC or counter check; modelled) | {c['baseline_accepted']} | {c['baseline_rejected']} |",
            f"| Protected (IoTShield gateway) | {c['protected_accepted']} | {c['protected_rejected']} |",
            "",
            "The baseline rejects only payloads that are not parseable sensor JSON. Every authentication, "
            "integrity and replay attack that is well-formed JSON passes it.",
        ]
    else:
        lines.append("No baseline rows in the CSV (re-run `py -m attacks.run_lab`).")

    lines += ["", "## Known limitations", ""] + [f"- {text}" for text in LIMITATIONS]
    lines += ["", "![Accepted vs rejected](accepted_vs_rejected.png)", ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate the IoTShield report and chart")
    parser.add_argument("--csv", type=Path, default=PROJECT_ROOT / "results" / "attack_results.csv")
    parser.add_argument("--out", type=Path, default=None, help="output folder (default: the CSV's folder)")
    args = parser.parse_args(argv)
    out_dir = args.out or args.csv.parent
    try:
        summary = summarise(load_results(args.csv))
    except ResultsError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if summary["total_tests"] == 0:
        print("Error: the CSV has no lab scenario rows (only live traffic). Run: py -m attacks.run_lab",
              file=sys.stderr)
        return 1
    out_dir.mkdir(parents=True, exist_ok=True)
    chart_path = out_dir / "accepted_vs_rejected.png"
    report_path = out_dir / "summary_report.md"
    make_chart(summary, chart_path)
    report_path.write_text(build_markdown(summary, args.csv), encoding="utf-8")
    print(f"Report: {report_path}")
    print(f"Chart : {chart_path}")
    print(f"{summary['passed']}/{summary['total_tests']} scenarios passed, {summary['failed']} failed.")
    return 0 if summary["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
