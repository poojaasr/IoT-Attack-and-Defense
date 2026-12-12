# IoTShield: An IoT Attack and Defense Lab

A small, runnable lab that shows how an MQTT telemetry system can be attacked in a **controlled, local** environment, and how JWT authentication, HMAC-SHA256 integrity and replay counters detect or stop spoofed, altered and duplicated messages.

> **Safety.** The simulators are in-process and open no network connections. Live demos use your own local broker. Do not point any part of this project at third-party brokers or real devices.

## Problem statement

TLS protects MQTT traffic between a client and the broker, but it does not tell the *consumer* who produced a reading, whether it was changed by a compromised publisher or bridge, or whether it is a re-sent copy of an old message. A subscriber that trusts whatever arrives on a topic can be fed forged data.

## Objectives

Baseline vs protected publisher - JWT device authentication - HMAC-SHA256 integrity - replay detection with per-device counters - a gateway that forwards **only** validated messages to a separate verified topic - structured logging - controlled spoofing / tampering / replay simulations - automated tests - a pandas/matplotlib report.

## Architecture

```mermaid
flowchart LR
    BP["Baseline publisher<br/>(no JWT/HMAC)"] --> B[("MQTT broker")]
    PP["Protected publisher<br/>JWT + HMAC + counter"] --> B
    B -->|"iotshield/device001/telemetry"| G["Security gateway<br/>schema - JWT - HMAC - replay"]
    G -->|"accepted only"| V[("iotshield/device001/verified")]
    V --> S["Verified subscriber"]
    G -.-> L["gateway.log / attack_results.csv"] -.-> A["pandas + matplotlib report"]
```

Details, validation order and the TLS / JWT / HMAC / replay comparison: [`docs/architecture.md`](docs/architecture.md).

## Technology stack

Python 3.11+ (developed and tested on 3.13) - paho-mqtt 2.x (callback API v2) - PyJWT (HS256) - HMAC-SHA256 (`hmac`, `hashlib`) - JSON - pytest - pandas - matplotlib - Mosquitto (broker) - environment variables / `.env` - Git.

## Directory structure

```
IoTShield/
  README.md  requirements.txt  pytest.ini  .gitignore  .env.example  (.env: local only)
  config/       settings.py  generate_env.py  mosquitto_local.conf
  common/       mqtt_client.py             # only place that builds a Paho client
  publisher/    baseline_publisher.py  protected_publisher.py  runner.py
  security/     jwt_security.py  hmac_security.py  replay_protection.py
                telemetry.py  decision_log.py  security_gateway.py
  subscriber/   verified_subscriber.py
  attacks/      spoofing_simulator.py  message_tampering_simulator.py  replay_simulator.py
                malformed_input_simulator.py  lab_common.py  run_lab.py
  tests/        test_jwt_security.py  test_hmac_security.py  test_replay_protection.py
                test_gateway.py  test_config.py  test_lab_and_analysis.py  conftest.py
  analysis/     analyze_results.py  generate_report.py
  node_red/     flows.json                 # optional live dashboard
  results/      (generated: logs, CSV, report, chart)
  docs/         architecture.md  threat_model.md  test_plan.md  demo_guide.md  windows_guide.md  node_red.md
```

Files beyond the brief, and why: `common/mqtt_client.py` and `publisher/runner.py` avoid duplicating Paho/publish code; `security/telemetry.py` and `security/decision_log.py` keep the schema and logging in one place; `malformed_input_simulator.py` exercises the gateway's input validation; `docs/windows_guide.md` holds the step-by-step Windows instructions.

## Installation (Windows, PowerShell)

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install --upgrade pip
py -m pip install -r requirements.txt
py -m config.generate_env
```

If PowerShell blocks `Activate.ps1`, do not change system policy: replace `py` with `.\.venv\Scripts\python.exe` in every command. Full beginner guide with broker setup and troubleshooting: [`docs/windows_guide.md`](docs/windows_guide.md).

## Configuration

All settings are environment variables, read from `.env` (copy of `.env.example`) in the project root; real environment variables override the file.

| Variable | Default | Meaning |
|---|---|---|
| `MQTT_HOST` / `MQTT_PORT` | `localhost` / 1883 (8883 with TLS) | Broker |
| `MQTT_TLS_ENABLED` | false for loopback, **true otherwise** | Plain TCP is refused for non-loopback hosts |
| `MQTT_CA_CERT`, `MQTT_CLIENT_CERT`, `MQTT_CLIENT_KEY` | empty | TLS files. Certificate **and** hostname verification are always on |
| `MQTT_USERNAME` / `MQTT_PASSWORD` | empty | Only credentials supplied by the broker's owner |
| `TOPIC_INCOMING` / `TOPIC_VERIFIED` | `iotshield/device001/telemetry` / `.../verified` | Must differ, no wildcards |
| `TOPIC_EVENTS` | `iotshield/device001/events` | Gateway decision records (reason codes only) for dashboards; empty disables; must differ from the other two |
| `JWT_SECRET`, `HMAC_KEY` | **none (required)** | >= 32 chars, must differ. Missing/placeholder values stop the gateway and protected publisher with a clear error |
| `JWT_LIFETIME_SECONDS`, `PUBLISH_INTERVAL_SECONDS` | 120, 2 | Token life, publish rate |
| `GATEWAY_LOG_FILE`, `RESULTS_CSV_FILE`, `VERIFIED_CSV_FILE` | `results/...` | Output files |
| `REPLAY_STATE_FILE` | empty (memory only) | Set to persist replay counters across gateway restarts |

## Running

```powershell
py -m pytest -v                       # automated tests, no broker needed
py -m attacks.run_lab --report        # controlled lab + report + chart, no broker needed
```

Live system (five terminals, details in the Windows guide):

```powershell
& "C:\Program Files\mosquitto\mosquitto.exe" -c config\mosquitto_local.conf -v   # 1 broker
py -m security.security_gateway                                                # 2 gateway
py -m subscriber.verified_subscriber --csv                                     # 3 subscriber
py -m publisher.protected_publisher --count 10                                 # 4 protected device
py -m publisher.baseline_publisher --count 3                                   # 5 baseline device
py -m analysis.generate_report                                                 # report from the CSV
```

## Live dashboard (optional)

A Node-RED flow in `node_red/flows.json` shows verified readings and gateway decisions live. Setup: [`docs/node_red.md`](docs/node_red.md). It was checked structurally and by running its function nodes in Node.js; it has not been imported into a running Node-RED here.

## Testing procedure

`py -m pytest -v` runs 152 test cases (JWT, HMAC, replay, gateway incl. a fake-client test of the Paho wrapper, configuration, lab and analysis). Test-to-behaviour mapping: [`docs/test_plan.md`](docs/test_plan.md). `py -m attacks.run_lab` prints, per scenario, ID, expected result, actual result, PASS/FAIL and the control tested.

## Example output

Real output from a run (local test broker, 4 protected + 2 baseline messages):

```
[protected] device001 counter=1 temp=23.0C humidity=43.2% jwt+hmac qos=1 confirmed by broker
[gateway] ACCEPT device=device001 counter=1
[gateway] REJECT (jwt.missing_token) device=device001 counter=1      <- baseline publisher
[verified] device001 #1  temp=23.0C  humidity=43.2%  at 2026-11-01T12:42:11+00:00
```

Live replay and tamper attempts against the same broker:

```
[gateway] ACCEPT device=device001 counter=1000
[gateway] REJECT (replay.duplicate_counter) device=device001 counter=1000
[gateway] REJECT (hmac.invalid_signature) device=device001 counter=1000
```

Lab run (`py -m attacks.run_lab`): `Protected gateway: 39/39 scenarios behaved as expected`; the generated report (`results/summary_report.md`) shows 5 messages accepted, 34 rejected, and that a modelled unprotected receiver accepts 28 of the same 34 hostile messages while the gateway accepts none.

## Project Screenshots

### 1. Security Gateway Decisions
![Gateway Security Decisions](IoT-attack-and-defence/IoTShield/Screenshots/gateway-security-decisions.png)

### 2. Verified IoT Telemetry
![Verified Telemetry](IoT-attack-and-defence/IoTShield/Screenshots/verified-telemetry.png)

### 3. Node-RED Monitoring Dashboard
![Node-RED Dashboard](IoT-attack-and-defence/IoTShield/Nodered%20screenshots/nodered01.jpeg)

![Node-RED Dashboard Details](IoT-attack-and-defence/IoTShield/Nodered%20screenshots/nodered02.jpeg)

## Interpreting results

* **PASS** means the gateway's decision *and* reason both equal the expectation for that scenario.
* The positive controls (C-01, C-02, TM-09, RP-01, RP-03) must be accepted; otherwise "everything is rejected" would prove nothing.
* Rejection reasons are grouped by stage: `schema.*`, `jwt.*`, `hmac.*`, `replay.*`, `forward.*`.
* The baseline column is a **model** of an unprotected receiver; it illustrates what the missing controls permit, it is not a measurement of a real product.
* Evidence is limited to what the CSV contains. Nothing here shows resistance to attacks that were not simulated.

## Security considerations

* A message on the verified topic passed the gateway's configured checks. It does not mean the whole system is secure: the broker must restrict publishing on the verified topic to the gateway (ACLs).
* JWT with HS256 and one HMAC key are **shared secrets**: fine for a student lab, not equivalent to production device identity (per-device keys or X.509 certificates, secure element, rotation, revocation).
* TLS verification is never disabled; `tls_insecure_set` and `CERT_NONE` are not used. Plaintext is allowed only to loopback.
* Secrets come only from the environment / `.env` (git-ignored). Logs hold reason codes and sanitised ids, never keys, passwords or tokens.
* Distinct secrets for JWT and HMAC are enforced.
* Gateway fails closed: any unexpected error is a REJECT.

## Limitations

* The sandbox this project was built in could not install Mosquitto. Live flows were verified with the real Paho 2.1.0 client against a small stand-in MQTT broker; **run the live steps against Mosquitto on your machine**. TLS to a broker is implemented but was not exercised end to end. The project was developed on Linux (Python 3.13); the Windows commands were written from the spec and are untested on Windows.
* In-memory replay counters reset on gateway restart (optional `REPLAY_STATE_FILE`); no multi-gateway support.
* Single device id per publisher process; QoS 1 can deliver duplicates, which the counter rejects (correctly, as duplicates).
* No rate limiting or denial-of-service protection.
* No broker ACL/user setup is automated.

## Future enhancements

Per-device keys or X.509 client certificates; asymmetric JWT (ES256); broker ACL and password-file generator; database-backed counters and a sliding window for out-of-order delivery; token refresh; Prometheus metrics; a live dashboard; Dockerised Mosquitto with TLS; CI on GitHub Actions.
