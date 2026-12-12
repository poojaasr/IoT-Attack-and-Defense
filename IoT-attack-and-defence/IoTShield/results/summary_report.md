# IoTShield lab report

Generated 2026-11-08 06:09:19 UTC from `attack_results.csv`.

## Summary

| Metric | Value |
|---|---|
| Total tests executed | 39 |
| Passed | 39 |
| Failed | 0 |
| Messages accepted | 5 |
| Messages rejected | 34 |

A test PASSES when the gateway's decision AND rejection reason equal the expectation.

## Results by scenario group

| Group | Accepted | Rejected | Passed |
|---|---|---|---|
| control | 2 | 0 | 2/2 |
| malformed_input | 0 | 10 | 10/10 |
| replay | 2 | 8 | 10/10 |
| spoofing | 0 | 8 | 8/8 |
| tampering | 1 | 8 | 9/9 |

## Rejection reasons grouped by category

| Category | Count |
|---|---|
| hmac | 8 |
| jwt | 8 |
| replay | 7 |
| schema | 11 |

| Reason | Count |
|---|---|
| `hmac.invalid_signature` | 7 |
| `hmac.missing_hmac` | 1 |
| `jwt.device_mismatch` | 2 |
| `jwt.expired_token` | 2 |
| `jwt.invalid_algorithm` | 1 |
| `jwt.invalid_signature` | 1 |
| `jwt.malformed_token` | 1 |
| `jwt.missing_token` | 1 |
| `replay.counter_out_of_order` | 1 |
| `replay.duplicate_counter` | 1 |
| `replay.invalid_counter_type` | 3 |
| `replay.invalid_counter_value` | 2 |
| `schema.invalid_device_id` | 1 |
| `schema.invalid_encoding` | 1 |
| `schema.invalid_field_type` | 1 |
| `schema.invalid_json` | 3 |
| `schema.missing_fields` | 1 |
| `schema.not_json_object` | 1 |
| `schema.payload_too_large` | 1 |
| `schema.unexpected_fields` | 1 |
| `schema.value_out_of_range` | 1 |

## Baseline vs protected

The same 34 hostile messages (spoofed, tampered, replayed, malformed) were shown to the protected gateway and to a model of an unprotected receiver.

| Receiver | Hostile messages accepted | Hostile messages rejected |
|---|---|---|
| Baseline (no JWT, HMAC or counter check; modelled) | 28 | 6 |
| Protected (IoTShield gateway) | 0 | 34 |

The baseline rejects only payloads that are not parseable sensor JSON. Every authentication, integrity and replay attack that is well-formed JSON passes it.

## Known limitations

- The lab runs in-process with throw-away random keys; it is evidence about the gateway's validation logic, not about a deployed broker, network or device.
- The 'baseline' column comes from a model of an unprotected receiver (any well-formed JSON with numeric readings is accepted). It illustrates the missing controls; it is not a measurement of a real system.
- JWT (HS256) and HMAC use shared secrets: anyone holding them can impersonate any device. Production systems need per-device credentials or certificates.
- Replay counters are in-memory by default; a gateway restart forgets them unless REPLAY_STATE_FILE is set.
- Rejections are counted per message. Resource-exhaustion (denial of service) protection is out of scope.
- Anyone who may publish directly to the verified topic bypasses the gateway; broker ACLs must prevent that.

![Accepted vs rejected](accepted_vs_rejected.png)
