# Demo guide (about 10 minutes)

Preparation (before the audience arrives): complete steps 1-6 of `docs/windows_guide.md`, run `py -m pytest -q` once, open five PowerShell windows in the project folder with the venv active, and start the broker in window 1. Use only your own laptop.

## 1. The problem (1 min)
"An IoT sensor publishes readings over MQTT. TLS protects the wire, but the *message* can still be forged, edited or replayed by anyone who can reach the broker. IoTShield adds three application-layer checks and shows what each one stops."

Show the diagram in `docs/architecture.md`.

## 2. The unprotected baseline (2 min)
Window 2: `py -m security.security_gateway` - window 3: `py -m subscriber.verified_subscriber`.
Window 5: `py -m publisher.baseline_publisher --count 3`.

Point out: the gateway prints `REJECT (jwt.missing_token)`, the subscriber stays empty. Explain that a consumer without these checks would have accepted every one of those messages (the lab's baseline model does exactly that).

## 3. The protected path (2 min)
Window 4: `py -m publisher.protected_publisher --count 5`.

Point out: `confirmed by broker` (QoS 1), gateway `ACCEPT`, subscriber `[verified] ...`. Explain the three fields: `jwt` = who, `hmac` = unchanged, `counter` = new.

## 4. The three attacks, safely (3 min)
Stop the gateway and subscriber (Ctrl+C), then in window 2: `py -m attacks.run_lab`.

Talk through one scenario per group (all in-process with throw-away keys, no network):
* **Spoofing** `SP-02` - token signed with another key -> `jwt.invalid_signature`; `SP-03` - another device's genuine token -> `jwt.device_mismatch`.
* **Tampering** `TM-01` - temperature changed after signing -> `hmac.invalid_signature`; `TM-09` - the untouched original is still accepted (rejected copies did not move the counter).
* **Replay** `RP-02` - exact copy of an accepted message, valid JWT and HMAC, still refused -> `replay.duplicate_counter`. This is why HMAC alone is not enough.

## 5. Evidence (1.5 min)
`py -m analysis.generate_report`, then open `results\accepted_vs_rejected.png` and `results\summary_report.md`: totals, reasons by category, baseline vs protected.
`py -m pytest -v` shows the same controls as automated tests.

## 6. Limits - say them yourself (30 s)
Shared secrets are not production device identity; in-memory counters reset on restart (optional file store exists); the broker's ACLs must stop others publishing to the verified topic; the "baseline" is a model, not a measurement. See `docs/threat_model.md`.

## Likely questions
* *Why both JWT and HMAC?* JWT answers "who", HMAC answers "unchanged". The HMAC also covers the JWT, so tokens cannot be swapped.
* *Why check replay after HMAC?* An unauthenticated sender must not be able to influence counter state.
* *Does TLS make this unnecessary?* No: TLS ends at the broker and does not identify the device or stop replays by an authorised publisher.
