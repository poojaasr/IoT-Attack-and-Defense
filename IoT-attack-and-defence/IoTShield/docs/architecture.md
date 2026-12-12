# Architecture

## Diagram

```mermaid
flowchart TD
    subgraph Device side
        BP["Baseline publisher<br/>(no JWT / no HMAC)"]
        PP["Protected publisher<br/>JWT + HMAC-SHA256 + counter"]
    end
    B[("MQTT broker<br/>Mosquitto, local")]
    subgraph Gateway["IoTShield security gateway"]
        direction TB
        V1["1-5 Size, UTF-8, JSON, schema"] --> V2["6 JWT: signature, expiry,<br/>claims, device binding"]
        V2 --> V3["7 HMAC-SHA256 integrity"] --> V4["8 Replay check<br/>(read-only)"]
        V4 --> V5["9 Publish to verified topic"] --> V6["10 Commit counter"]
    end
    VT[("iotshield/device001/verified")]
    SUB["Verified subscriber<br/>console + CSV"]
    LOGS["gateway.log (JSON lines)<br/>attack_results.csv"]
    AN["analysis: pandas + matplotlib<br/>summary_report.md, chart"]

    BP -->|"telemetry topic"| B
    PP -->|"telemetry topic, QoS 1"| B
    B --> Gateway
    Gateway -->|"accepted only"| VT
    VT --> SUB
    Gateway -.->|"every decision"| LOGS
    LOGS --> AN
```

Optionally the gateway also publishes one decision record per message (reason codes only) to `iotshield/device001/events`, which `node_red/flows.json` turns into a live dashboard (`docs/node_red.md`).

Rejected messages stop inside the gateway: they are logged, never forwarded, and never advance the replay counter.

## Components

| Module | Responsibility |
|---|---|
| `config/settings.py` | Single source of configuration (environment variables, optional `.env`). Validates secrets, topics, TLS rules. |
| `common/mqtt_client.py` | The only code that builds a Paho client (auth, TLS with verification on). |
| `security/telemetry.py` | Message schema, field validation, message builders shared by publishers, gateway and lab. |
| `security/jwt_security.py` | Create/verify device tokens (HS256, expiry, claims, identity binding). |
| `security/hmac_security.py` | Canonicalisation, HMAC-SHA256 generation and constant-time verification. |
| `security/replay_protection.py` | Per-device counters: in-memory and optional file-backed. |
| `security/decision_log.py` | JSON-lines log and CSV results writer. |
| `security/security_gateway.py` | The validation pipeline (`SecurityGateway`, no MQTT) and its Paho wrapper (`GatewayMQTTApp`). |
| `publisher/` | Baseline and protected simulated devices; shared publish loop in `runner.py`. |
| `subscriber/verified_subscriber.py` | Reads the verified topic; optional CSV. |
| `attacks/` | In-process, local-only scenarios fed to a gateway with throw-away keys. |
| `analysis/` | pandas summary, markdown report, matplotlib chart, all from the saved CSV. |

## Message format

```json
{
  "device_id": "device001", "temperature": 25.4, "humidity": 61.5, "counter": 1,
  "timestamp": "2026-11-01T09:00:00+00:00", "jwt": "<signed-token>", "hmac": "<hex digest>"
}
```

* **Canonical form for signing** (`hmac_security.canonicalize`): every field except `hmac`, JSON with sorted keys, no whitespace, ASCII-escaped, NaN/Infinity forbidden. Publisher, gateway and lab all call this one function.
* The HMAC therefore covers `device_id`, both readings, `counter`, `timestamp` **and the `jwt`**.
* The gateway forwards only `device_id, temperature, humidity, counter, timestamp` plus `verified_at`. Credentials are never republished.

## Validation order and why

1. Payload size limit, 2. UTF-8, 3. JSON, 4. must be an object, 5. field names/types/ranges
2. JWT (who is speaking, bound to `device_id`)
3. HMAC (was anything changed)
4. Replay check (is it new) - after authentication so an unauthenticated sender can never probe or influence counter state
5. Publish to the verified topic
6. Commit the counter - only after the publish succeeded, so a broker failure does not burn a counter

Any exception inside the pipeline is converted to `REJECT (gateway.internal_error)`: the gateway fails closed.

## Four different protections (do not confuse them)

| Mechanism | Question it answers | What it does NOT do |
|---|---|---|
| **TLS** (transport) | Can someone on the network read or alter the bytes in transit? Is the broker who it claims to be? | Say nothing about who the *device* is, and ends at the broker: a malicious publisher with broker access is unaffected. |
| **JWT** (message authentication) | Does this message come from a holder of a token issued for this device? | Does not detect changes to the sensor values; a stolen token works until it expires. |
| **HMAC** (integrity) | Is every field exactly as the key holder signed it? | A valid HMAC stays valid forever: it says nothing about freshness. |
| **Counter** (replay prevention) | Is this message newer than everything already accepted? | Does not authenticate or protect integrity by itself. |

The layers are complementary; the lab shows that removing any one of them lets a specific attack through.

## Replay protection limits

The default counter store is in memory: a gateway restart forgets it (the short JWT lifetime limits the window, but does not close it). `REPLAY_STATE_FILE` enables `PersistentReplayProtector` (atomic JSON file, fails closed on a corrupt file). Several gateway instances need a shared store such as a database.
