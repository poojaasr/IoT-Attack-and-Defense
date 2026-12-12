"""Run the controlled attack-and-defense lab (no broker, no network).

Every scenario is fed to an in-process SecurityGateway that uses random throw-away keys.
The same payloads are also shown to a model of an unprotected receiver for comparison.
Results go to results/attack_results.csv and results/gateway.log.

Usage (project root):
    py -m attacks.run_lab              # run, overwrite the results files
    py -m attacks.run_lab --append     # keep rows already in the results CSV
    py -m attacks.run_lab --report     # also build the report and chart
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from attacks import malformed_input_simulator, message_tampering_simulator, replay_simulator, spoofing_simulator
from attacks.lab_common import LabFixtures, Scenario, UnprotectedReceiver
from config.settings import PROJECT_ROOT
from security.decision_log import ACCEPT, REJECT, DecisionLogger
from security.security_gateway import LabContext, SecurityGateway


def control_scenarios(fx: LabFixtures) -> list[Scenario]:
    """Positive controls: legitimate traffic must flow, otherwise 'everything rejected' proves nothing."""
    return [
        Scenario("C-01", "control", fx.encode(fx.signed_message()), ACCEPT, "",
                 "Control: a valid protected message passes every check and is forwarded."),
        Scenario("C-02", "control", fx.encode(fx.signed_message()), ACCEPT, "",
                 "Control: the next valid message (counter + 1) is also accepted."),
    ]


def build_all(fx: LabFixtures) -> list[Scenario]:
    # Order matters: later scenarios rely on the counter state left by earlier ones.
    scenarios: list[Scenario] = []
    for builder in (control_scenarios, spoofing_simulator.build_scenarios, message_tampering_simulator.build_scenarios,
                    replay_simulator.build_scenarios, malformed_input_simulator.build_scenarios):
        scenarios.extend(builder(fx))
    return scenarios


def run(csv_path: Path, log_path: Path, append: bool = False, quiet: bool = False) -> int:
    if not append:
        for path in (csv_path, log_path):
            path.unlink(missing_ok=True)
    logger = DecisionLogger(log_path, csv_path)
    forwarded: list[tuple[str, str]] = []
    fx = LabFixtures()
    gateway = SecurityGateway(
        jwt_secret=fx.jwt_secret,
        hmac_key=fx.hmac_key,
        verified_topic="iotshield/lab/verified",
        publish_fn=lambda topic, payload: forwarded.append((topic, payload)),
        logger=logger,
    )
    baseline = UnprotectedReceiver()
    scenarios = build_all(fx)
    out = (lambda *a, **k: None) if quiet else print

    out("IoTShield controlled lab - in-process only, no network, throw-away keys")
    out("=" * 78)
    failures = accepted = 0
    for scenario in scenarios:
        context = LabContext(scenario.test_id, scenario.attack_type, scenario.expected_decision,
                             scenario.expected_reason, scenario.control_tested)
        decision = gateway.process(scenario.payload, context)
        passed = decision.decision == scenario.expected_decision and decision.reason == scenario.expected_reason
        failures += not passed
        accepted += decision.accepted
        expected = scenario.expected_decision + (f" ({scenario.expected_reason})" if scenario.expected_reason else "")
        actual = decision.decision + (f" ({decision.reason})" if decision.reason else "")
        out(f"[{'PASS' if passed else 'FAIL'}] {scenario.test_id:<6} expected={expected}")
        out(f"       actual  ={actual}")
        out(f"       control : {scenario.control_tested}")

        b_decision, b_reason, b_device, b_counter = baseline.process(scenario.payload)
        logger.record(decision=b_decision, reason=b_reason, stage="baseline", device_id=b_device,
                      counter=b_counter, mode="baseline", test_id=scenario.test_id,
                      attack_type=scenario.attack_type,
                      control_tested="Unprotected receiver model: no JWT, HMAC or counter checks.")

    forwarding_ok = len(forwarded) == accepted
    out("=" * 78)
    out(f"Protected gateway: {len(scenarios) - failures}/{len(scenarios)} scenarios behaved as expected "
        f"({failures} failed).")
    out(f"Forwarding check: {accepted} accepted, {len(forwarded)} forwarded to the verified topic -> "
        f"{'OK (rejected messages were not forwarded)' if forwarding_ok else 'MISMATCH'}")
    out(f"Results: {csv_path}")
    return 0 if failures == 0 and forwarding_ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="IoTShield controlled attack lab")
    parser.add_argument("--csv", type=Path, default=PROJECT_ROOT / "results" / "attack_results.csv")
    parser.add_argument("--log", type=Path, default=PROJECT_ROOT / "results" / "gateway.log")
    parser.add_argument("--append", action="store_true", help="do not overwrite existing results")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--report", action="store_true", help="generate the report and chart afterwards")
    args = parser.parse_args(argv)
    code = run(args.csv, args.log, append=args.append, quiet=args.quiet)
    if args.report:
        from analysis import generate_report

        report_code = generate_report.main(["--csv", str(args.csv), "--out", str(args.csv.parent)])
        code = code or report_code
    return code


if __name__ == "__main__":
    sys.exit(main())
