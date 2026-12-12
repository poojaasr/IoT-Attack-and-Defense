# Test plan

Run everything with `py -m pytest -v` (no broker, no network). Several tests are parametrised, so pytest reports more cases than there are functions. The lab scenarios are run with `py -m attacks.run_lab`.

## A. Automated tests (`tests/`)

### JWT - `test_jwt_security.py`
| Test | Expected security behaviour |
|---|---|
| `test_valid_token_is_accepted` | Valid token returns claims (`sub`, `iss`, `aud`). |
| `test_expired_token_is_rejected` | `jwt.expired_token`. |
| `test_token_signed_with_wrong_secret_is_rejected` | `jwt.invalid_signature`. |
| `test_token_for_another_device_is_rejected` | `jwt.device_mismatch`. |
| `test_missing_or_non_string_token_is_rejected` | `jwt.missing_token` for None, empty, numbers, lists. |
| `test_malformed_token_is_rejected` | `jwt.malformed_token`. |
| `test_alg_none_token_is_rejected`, `test_other_hmac_algorithm_is_rejected` | Algorithm is pinned: `jwt.invalid_algorithm`. |
| `test_token_missing_a_required_claim_is_rejected` | `jwt.missing_claims` for each of exp/sub/iat/iss/aud. |
| `test_wrong_issuer_and_audience_are_rejected` | `jwt.invalid_issuer`, `jwt.invalid_audience`. |
| `test_token_lifetime_is_configurable`, `test_invalid_lifetime_is_refused` | Lifetime honoured; non-positive/bool/float refused. |
| `test_empty_secret_is_a_configuration_error_not_a_bad_message` | Empty secret raises, never silently accepts. |

### HMAC - `test_hmac_security.py`
| Test | Expected security behaviour |
|---|---|
| `test_valid_hmac_is_accepted` | Correct signature verifies. |
| `test_changing_any_signed_field_is_rejected` | device_id, temperature, humidity, counter, timestamp, jwt each -> `hmac.invalid_signature`. |
| `test_adding_a_field_after_signing_is_rejected`, `test_removing_a_field_after_signing_is_rejected` | Field set is covered by the signature. |
| `test_missing_hmac_is_rejected` | `hmac.missing_hmac`. |
| `test_non_string_signature_is_rejected` | `hmac.malformed_signature`. |
| `test_signature_from_another_key_is_rejected`, `test_non_ascii_signature_does_not_crash` | Wrong key / hostile signature -> `hmac.invalid_signature`, no exception. |
| `test_canonical_form_is_independent_of_key_order_and_excludes_hmac`, `test_canonical_form_is_compact_sorted_json` | One deterministic serialisation; `hmac` excluded. |
| `test_signature_is_hex_sha256_and_deterministic` | 64 hex chars, repeatable. |
| `test_nan_cannot_be_signed_or_verified` | `hmac.uncanonicalizable_message`. |
| `test_empty_key_is_refused` | Configuration error. |
| `test_valid_hmac_does_not_imply_freshness` | Documents that HMAC alone does not stop replay. |

### Replay - `test_replay_protection.py`
| Test | Expected security behaviour |
|---|---|
| `test_increasing_counters_are_accepted` | Normal flow. |
| `test_duplicate_counter_is_rejected` | `replay.duplicate_counter`. |
| `test_out_of_order_counter_is_rejected` | `replay.counter_out_of_order`. |
| `test_invalid_counter_type_is_rejected`, `test_boolean_counter_is_rejected` | `replay.invalid_counter_type` (text, float, None, list, dict, bytes, True/False). |
| `test_out_of_range_counter_is_rejected` | `replay.invalid_counter_value` (0, negative, > 2^63-1). |
| `test_check_never_changes_state`, `test_rejected_messages_never_advance_the_counter`, `test_stale_commit_cannot_move_the_counter_backwards` | Only a successful commit moves state, and never backwards. |
| `test_devices_are_tracked_independently` | Counters are per device. |
| `test_persistent_counters_survive_a_restart`, `test_in_memory_protector_forgets_after_restart` | Optional persistence works; in-memory limitation is demonstrated. |
| `test_corrupt_state_file_fails_closed`, `test_state_file_contains_only_counters`, `test_failed_save_still_blocks_replay_in_memory` | Persistent store fails safe. |

### Gateway - `test_gateway.py`
| Test | Expected security behaviour |
|---|---|
| `test_valid_message_is_accepted_and_forwarded` | Valid telemetry reaches the verified topic. |
| `test_forwarded_message_carries_no_credentials` | No `jwt`/`hmac` republished. |
| `test_increasing_counters_are_all_accepted` | Sequence accepted. |
| `test_invalid_telemetry_is_rejected_and_not_forwarded` (9 cases) | Missing JWT, altered temperature/counter, missing or wrong-key HMAC, relabelled device, extra field, text/bool counter: correct reason, **nothing forwarded**. |
| `test_expired_token_is_rejected` | Expiry enforced at the gateway. |
| `test_replayed_message_is_rejected_but_original_was_accepted`, `test_older_counter_is_rejected` | Replay protection integrated. |
| `test_rejected_messages_do_not_advance_the_counter` | Rejection leaves counter state untouched. |
| `test_malformed_payloads_are_rejected_gracefully` | Empty, non-JSON, bad UTF-8, arrays, NaN, oversized, deeply nested. |
| `test_out_of_range_and_bad_types_are_rejected` | Range/type/timestamp/device-id checks. |
| `test_broker_publish_failure_rejects_and_keeps_counter` | Forward failure is a REJECT; retry still possible. |
| `test_unexpected_internal_error_fails_closed` | Internal error -> REJECT. |
| `test_gateway_requires_both_secrets` | Constructor refuses empty secrets. |
| `test_every_decision_is_logged_with_reason`, `test_log_records_test_case_metadata`, `test_wrong_expectation_is_reported_as_fail` | Structured log/CSV: UTC time, device, counter, decision, reason, test id, PASS/FAIL. |
| `test_logs_never_contain_secrets_or_tokens`, `test_log_injection_in_device_id_is_neutralised` | No secrets in logs; hostile text sanitised. |
| `test_mqtt_app_*` (3) | Paho wrapper with a fake client: subscribes on connect, forwards only valid messages (not retained), no subscribe when broker refuses, publish error code = not forwarded. |

| `test_every_decision_publishes_an_event`, `test_events_contain_no_payload_token_or_signature`, `test_events_are_off_by_default`, `test_event_publish_failure_does_not_change_the_decision` | Decision events for dashboards carry reason codes only, are optional, and cannot affect a decision. |

### Configuration - `test_config.py`
Defaults (incl. events topic default, disable, loop and wildcard refusal), TLS default for remote hosts, refusal of plaintext to a remote host, missing/short/placeholder/identical secrets, invalid ports/QoS/topics, `.env` parsing with environment precedence, secrets hidden from `repr`.

### Lab and analysis - `test_lab_and_analysis.py`
All lab scenarios PASS; all attack groups present; required CSV columns; summary numbers internally consistent; a FAIL row is counted and gives exit code 1; report and PNG are generated; missing/empty CSV handled; `--append` keeps rows.

## B. Controlled lab scenarios (`py -m attacks.run_lab`)

Each scenario reports ID, expected result, actual result, PASS/FAIL and the control exercised.

| Group | IDs | Control |
|---|---|---|
| Controls | C-01, C-02 | Valid traffic must flow (a gateway that rejects everything proves nothing). |
| Spoofing | SP-01..SP-08 | No token, wrong-key token, other device's token, expired, malformed, no HMAC, wrong HMAC key, `alg=none`. |
| Tampering | TM-01..TM-09 | Temperature, humidity, counter, timestamp, device id, swapped JWT, flipped signature char, extra field; TM-09 re-sends the original and must be accepted. |
| Replay | RP-01..RP-10 | Duplicate, older counter, expired token, five invalid counter shapes. |
| Malformed | MF-01..MF-10 | Non-JSON, bad UTF-8, non-object, missing field, wrong type, NaN, out of range, oversized, log injection, empty. |

## C. Manual end-to-end checks (local broker)

1. Protected publisher -> verified subscriber shows readings (acceptance criterion).
2. Baseline publisher -> gateway rejects with `jwt.missing_token`; nothing on the verified topic.
3. Gateway log and `attack_results.csv` contain one record per decision.

The development sandbox could not install Mosquitto; steps 1-3 were exercised there with the real Paho 2.1.0 client against a small stand-in MQTT broker. Repeat them against Mosquitto on your machine (see `docs/windows_guide.md`). TLS to a broker was **not** exercised.
