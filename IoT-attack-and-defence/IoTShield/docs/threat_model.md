# Threat model

Scope: a simulated device publishing telemetry to a broker, the IoTShield gateway, and a subscriber of verified data. The lab itself is local; this document describes what the *design* defends against.

## Assets

| Asset | Why it matters |
|---|---|
| Sensor readings (temperature, humidity) | Decisions downstream rely on them; forged values cause wrong actions. |
| Device identity (`device_id`) | Readings must be attributable to the right device. |
| `JWT_SECRET`, `HMAC_KEY` | Whoever holds them can impersonate any device. |
| Broker credentials / TLS keys | Control who may publish and subscribe. |
| Replay-counter state | Its integrity is what blocks replays. |
| Logs and result CSV | Evidence of decisions; must not leak secrets or be poisoned. |

## Trust boundaries

1. **Device -> broker** (untrusted network; protect with TLS plus broker authentication).
2. **Broker -> gateway** (everything arriving on the incoming topic is untrusted input).
3. **Gateway -> verified topic -> subscriber** (trusted only if broker ACLs let *only the gateway* publish on the verified topic).
4. **Host file system** (`.env`, logs, counter files: protect with OS permissions).

## Threats and controls (STRIDE-style)

| # | Threat | Control | Evidence in this project |
|---|---|---|---|
| T1 | Spoofing: a message without or with a wrong token | JWT signature, expiry, required claims, algorithm pinned to HS256 | SP-01, SP-02, SP-04, SP-05, SP-08; `test_jwt_security.py` |
| T2 | Impersonating another device with a valid token | `sub` claim must equal `device_id` | SP-03, TM-05 |
| T3 | Tampering with readings, counter or timestamp | HMAC-SHA256 over all fields incl. JWT, constant-time compare | TM-01..TM-08; `test_hmac_security.py` |
| T4 | Replay of a captured valid message | Strictly increasing per-device counter; short JWT lifetime | RP-02, RP-04, RP-05; `test_replay_protection.py` |
| T5 | Counter manipulation (bool, text, float, negative) | Strict integer validation; bool rejected explicitly | RP-06..RP-10 |
| T6 | Malformed / oversized input, NaN, log injection | Size cap, strict schema and ranges, sanitised log text | MF-01..MF-10 |
| T7 | Rejected messages influencing state | Check is read-only; counter committed only after forward succeeds | `test_rejected_messages_do_not_advance_the_counter` |
| T8 | Secret disclosure through logs or console | Secrets never passed to the logger; `repr` hides them; tests grep logs | `test_logs_never_contain_secrets_or_tokens` |
| T9 | Eavesdropping / on-path modification of traffic | MQTT over TLS with certificate **and** hostname verification (never disabled); plain TCP only for loopback | `config/settings.py`, `common/mqtt_client.py` |
| T10 | Gateway crash on hostile input | Every failure path returns a decision; unexpected exceptions fail closed | `test_unexpected_internal_error_fails_closed` |
| T11 | Dashboard data leaking secrets or being abused | Events carry only reason codes, stage, validated device id and counter; `test_events_contain_no_payload_token_or_signature`; event failures never change a decision | `test_gateway.py` events tests |

## Residual risks (not solved by this project)

* **Shared secrets.** With HS256 + one HMAC key, compromising either secret lets an attacker mint valid messages for *any* device. Production needs per-device keys or X.509 client certificates and a secure element or key store.
* **Verified-topic bypass.** Anyone who can publish to the verified topic skips the gateway. Mosquitto ACLs must allow only the gateway's account to write there.
* **Replay window after restart** with the in-memory counter store; also a stolen but unexpired token + valid message pair can be replayed only until a newer counter has been accepted.
* **Counter desynchronisation.** A device that loses its counter (re-flash) is rejected until counters catch up; the lab publisher persists its counter to avoid this.
* **Availability.** No rate limiting: flooding the broker or gateway is not mitigated.
* **Clock trust.** Token expiry relies on the gateway and device clocks being roughly aligned.
* **Local demo credentials.** The lab broker is anonymous on loopback; that is acceptable only on a single machine.
* The events topic and Node-RED are display aids. Anyone who can publish to the events topic can fake dashboard numbers, and an exposed Node-RED editor can run code on the host: bind it to 127.0.0.1.
* The sensor itself may be physically manipulated; message security does not make the *reading* true.
