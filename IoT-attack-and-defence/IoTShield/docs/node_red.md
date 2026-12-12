# Live dashboard with Node-RED (optional)

Node-RED is not required by the lab. It adds a live dashboard on top of the two topics the gateway publishes:

| Topic | Content |
|---|---|
| `iotshield/device001/verified` | Validated telemetry (temperature, humidity, counter, timestamp). |
| `iotshield/device001/events` | One record per gateway decision: `ts, decision, reason, stage, device_id, counter`. Reason codes only, never payloads, tokens or keys. Set `TOPIC_EVENTS=` (empty) in `.env` to turn it off. |

The flow in `node_red/flows.json` shows: temperature and humidity gauges, a live readings chart, the last verified reading, accepted / rejected counters, the rejected share, the last rejection with its reason, a bar chart of rejections by control (schema, jwt, hmac, replay), and a Reset counters button.

## Setup on Windows

1. Install Node.js LTS from <https://nodejs.org/>.
2. In PowerShell: `npm install -g --unsafe-perm node-red`
3. Restrict the editor to your own machine. Run `node-red` once, stop it with Ctrl+C, then open `C:\Users\<you>\.node-red\settings.js` and set `uiHost: "127.0.0.1",` (remove the leading `//`). The editor can run code on your PC, so never expose it to a network without `adminAuth`.
4. Start it: `node-red` and open <http://127.0.0.1:1880>.
5. Menu (top right) > Manage palette > Install > search `node-red-dashboard` > Install.
6. Menu > Import > Select a file to import > `node_red\flows.json` > Import, then press **Deploy**.
7. If your broker is not `localhost:1883`, double-click a blue MQTT node > pencil icon next to the broker and edit it. For a TLS broker tick *Use TLS*, add your CA certificate and keep *Verify server certificate* ticked.
8. Start the lab (broker, gateway, protected publisher as in `docs/windows_guide.md`) and open the dashboard at <http://127.0.0.1:1880/ui>.

To see rejections, also run `py -m publisher.baseline_publisher --count 3`. Replays and tampering are in the in-process lab (`py -m attacks.run_lab`), which does not use the broker.

## Notes

* The dashboard is display only. It plays no part in security decisions.
* Anyone who can publish to the events topic can fake dashboard numbers. Restrict that topic with broker ACLs, like the verified topic.
* Counters live in Node-RED flow context and reset on restart or with the button.
* `flows.json` targets `node-red-dashboard` 3.x (the classic dashboard).

## Verification status

The three function nodes were run against sample messages in Node.js, and the JSON structure (unique ids, every wire and group reference resolves) was checked. The flow was **not** imported into a running Node-RED here, because it could not be installed in the build sandbox. If an import warning or an empty widget appears, tell me the message and I will adjust it.
