# Windows execution guide (Windows 10 / 11)

Commands are for **PowerShell**. Run them in the order shown. Anything inside a grey box is typed exactly.

> **Environment variables:** this project reads `.env` from the project folder every time a program starts, so you do **not** need to set variables in each PowerShell window. (A variable you set with `$env:NAME=...` exists only in that one window.) Each *new* window does need its own virtual-environment activation (step 4).

## 1. Install Python

1. Download Python 3.11 or newer from <https://www.python.org/downloads/windows/> (developed and tested with 3.13).
2. In the installer tick **"Add python.exe to PATH"** and keep **"py launcher"** enabled, then Install.
3. Open a new PowerShell and check:
   ```powershell
   py --version
   ```

## 2. Install and configure a local MQTT broker (Mosquitto)

1. Download the Windows installer from <https://mosquitto.org/download/> and install it (default folder `C:\Program Files\mosquitto`).
2. The project ships `config\mosquitto_local.conf`: loopback only (`127.0.0.1:1883`), no TLS, no login. It is for **your own machine only**.
3. Check the install:
   ```powershell
   & "C:\Program Files\mosquitto\mosquitto.exe" -h
   ```

## 3. Open PowerShell in the project root

Unzip `IoTShield.zip`, open the `IoTShield` folder in File Explorer, click the address bar, type `powershell` and press Enter. Or:

```powershell
cd C:\path\to\IoTShield
```

## 4. Create and activate a virtual environment

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**If PowerShell says "running scripts is disabled"** do *not* change system security settings. Skip activation and call the virtual environment's Python directly. Replace `py` with `.\.venv\Scripts\python.exe` in every command in this guide, for example:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -v
```

(`cmd.exe` users can run `.venv\Scripts\activate.bat` instead.)

## 5. Install dependencies

```powershell
py -m pip install --upgrade pip
py -m pip install -r requirements.txt
```

## 6. Configure

```powershell
py -m config.generate_env
```

This creates `.env` from `.env.example` with fresh, different random values for `JWT_SECRET` and `HMAC_KEY` (it never prints them and never overwrites an existing `.env`). Defaults already point at `localhost:1883` with the lab topics. Edit `.env` in Notepad only if you need to change something. `.env` is ignored by Git; never commit or share it.

## 7. Run the tests first (no broker needed)

```powershell
py -m pytest -v
```

All tests should pass. Then the controlled attack lab and the report (also no broker):

```powershell
py -m attacks.run_lab --report
```

## 8. Run the live system - five terminals

Open five PowerShell windows. In **each** of windows 2-5 first run `cd` to the project, then `.\.venv\Scripts\Activate.ps1` (or use the `.\.venv\Scripts\python.exe` form).

**Terminal 1 - broker**
```powershell
& "C:\Program Files\mosquitto\mosquitto.exe" -c config\mosquitto_local.conf -v
```
Leave it running. (If it says *address already in use*, the Mosquitto Windows service is already running on 1883; that is fine - skip this terminal, or stop the service from an Administrator PowerShell with `Stop-Service mosquitto`.)

**Terminal 2 - security gateway**
```powershell
py -m security.security_gateway
```
Expect: `[gateway] connected; listening on iotshield/device001/telemetry`

**Terminal 3 - verified subscriber** (`--csv` also saves readings to `results\verified_telemetry.csv`)
```powershell
py -m subscriber.verified_subscriber --csv
```

**Terminal 4 - protected publisher**
```powershell
py -m publisher.protected_publisher --count 10
```
Expect `... qos=1 confirmed by broker` per message; Terminal 2 shows `ACCEPT`, Terminal 3 shows `[verified] device001 #N ...`.

**Terminal 5 - baseline publisher (no JWT/HMAC), to see the contrast**
```powershell
py -m publisher.baseline_publisher --count 3
```
The gateway prints `REJECT (jwt.missing_token)` and nothing appears in Terminal 3.

Stop the gateway and subscriber with **Ctrl+C**.

## 9. Generate the analysis

```powershell
py -m analysis.analyze_results
py -m analysis.generate_report
```

The report is built from `results\attack_results.csv`. That file holds both the lab rows (`test_id` like `SP-01`) and, if you ran the live gateway, `LIVE` rows. To get a clean lab-only report run `py -m attacks.run_lab --report` (it overwrites the results files).

## 9b. Optional live dashboard

See `docs/node_red.md` for a Node-RED dashboard that shows verified readings and gateway decisions live.

## 10. Where things are

| What | Where |
|---|---|
| Gateway decisions (JSON lines) | `results\gateway.log` |
| Machine-readable results | `results\attack_results.csv` |
| Verified readings (if `--csv`) | `results\verified_telemetry.csv` |
| Summary report | `results\summary_report.md` |
| Chart | `results\accepted_vs_rejected.png` |
| Publisher counter | `results\.counter_device001.json` |

## 11. Using a remote or TLS broker (your own / authorised only)

Edit `.env`:
```
MQTT_HOST=broker.yourdomain.example
MQTT_USERNAME=<supplied by the broker's owner>
MQTT_PASSWORD=<supplied by the broker's owner>
MQTT_CA_CERT=C:\path\to\ca.crt       # only if the broker uses a private CA
```
For any host other than `localhost`, TLS is on by default (port 8883) with certificate and hostname verification, and plaintext is refused. Use only credentials the broker's owner gave you.

## 12. Troubleshooting

| Message / symptom | Meaning and fix |
|---|---|
| `git is not recognized` | Git is not installed or PowerShell was open during install. Install Git for Windows from <https://git-scm.com/download/win>, close and reopen PowerShell. Git is only needed for version control, not to run the lab. |
| `ModuleNotFoundError: No module named 'paho'` (or `jwt`, `pandas`) | The virtual environment is not active or packages are missing. Run `.\.venv\Scripts\Activate.ps1`, then `py -m pip install -r requirements.txt`. |
| `ModuleNotFoundError: No module named 'config'` | You are not in the project root. `cd` to the folder that contains `config\` and run commands as `py -m ...`. |
| `Connection refused by localhost:1883` | The broker is not running. Start Terminal 1. |
| `Cannot reach broker` / timeout | Wrong `MQTT_HOST`/`MQTT_PORT`, or a firewall. Check `.env`. |
| `broker refused the connection ... Not authorized` | Broker requires a login: set `MQTT_USERNAME`/`MQTT_PASSWORD` in `.env` to values from the broker's owner. Do not guess credentials. |
| `TLS certificate verification failed` | The broker certificate is not trusted or its name does not match `MQTT_HOST`. Point `MQTT_CA_CERT` at the CA that signed it and use the host name on the certificate. **Never disable verification.** |
| `REJECT (jwt.invalid_signature)` | Publisher and gateway have different `JWT_SECRET` values (different `.env` files). Use the same `.env`. |
| `REJECT (jwt.expired_token)` | Token lifetime passed (default 120 s), or the PC clocks differ. Raise `JWT_LIFETIME_SECONDS` a little or fix the clock. |
| `REJECT (jwt.missing_token)` | Message has no token: expected from the baseline publisher. |
| `REJECT (hmac.invalid_signature)` | A field changed after signing, or `HMAC_KEY` differs between publisher and gateway. |
| `REJECT (replay.duplicate_counter / counter_out_of_order)` | The gateway has already accepted this counter or a higher one. Correct for replays. It also happens if you delete `results\.counter_device001.json` (the publisher restarts at 1) while the gateway keeps running: restart the gateway too so both start fresh. |
| `Address already in use` | Another program (often the Mosquitto Windows service) already uses port 1883. Use it, stop it (`Stop-Service mosquitto`, as Administrator) or change `listener` in `config\mosquitto_local.conf` and `MQTT_PORT` in `.env`. |
| `Configuration error: JWT_SECRET is not set` | No `.env` yet. Run `py -m config.generate_env`. |
| `JWT_SECRET and HMAC_KEY must be different` / `at least 32 characters` | Fix the values in `.env` (or delete `.env` and regenerate). |
| `running scripts is disabled on this system` | See step 4: call `.\.venv\Scripts\python.exe` directly. |
| `Error: ...attack_results.csv not found` | Run `py -m attacks.run_lab` first. |
