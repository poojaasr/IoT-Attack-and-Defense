# IoT Attack and Defence

### IoTShield – Secure MQTT Communication and Attack Detection

IoTShield is a Python-based cybersecurity project that demonstrates common attack scenarios in Internet of Things (IoT) environments and implements defensive mechanisms to strengthen MQTT communication.

The project focuses on secure message transmission, authentication, integrity verification, replay protection, and security monitoring through a Node-RED dashboard.

## Key Features

- **MQTT Communication:** Enables communication between IoT publishers and subscribers.
- **Attack Simulation:** Includes controlled simulations of replay, spoofing, message tampering, and malformed input attacks.
- **JWT Authentication:** Provides token-based authentication.
- **HMAC-SHA256 Verification:** Ensures message integrity and authenticity.
- **Replay Protection:** Detects and rejects previously processed messages.
- **Security Gateway:** Evaluates incoming messages and records security decisions.
- **Telemetry Monitoring:** Tracks verified communication and security events.
- **Node-RED Dashboard:** Provides visual monitoring of the security system.

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core implementation |
| MQTT | IoT communication |
| Mosquitto | MQTT broker |
| JWT | Authentication |
| HMAC-SHA256 | Message integrity |
| Node-RED | Visual monitoring |
| Pandas | Results analysis |
| Matplotlib | Data visualization |
| Pytest | Automated testing |

## Project Structure

```text
IoT-attack-and-defence/
└── IoTShield/
    ├── analysis/
    ├── attacks/
    ├── common/
    ├── config/
    ├── docs/
    ├── node_red/
    ├── publisher/
    ├── security/
    ├── subscriber/
    ├── tests/
    ├── results/
    ├── Screenshots/
    ├── README.md
    └── requirements.txt
```

## Project Screenshots

### 1. Security Gateway Decisions

![Gateway Security Decisions](IoT-attack-and-defence/IoTShield/Screenshots/gateway-security-decisions.png)

### 2. Verified IoT Telemetry

![Verified Telemetry](IoT-attack-and-defence/IoTShield/Screenshots/verified-telemetry.png)

### 3. Node-RED Monitoring Dashboard

![Node-RED Workflow](IoT-attack-and-defence/IoTShield/Screenshots/nodered-workflow.png)

## Security Mechanisms

The project demonstrates multiple defensive mechanisms:

- Authentication using JSON Web Tokens (JWT).
- Message integrity verification using HMAC-SHA256.
- Replay attack prevention.
- Validation of incoming MQTT messages.
- Logging and monitoring of security decisions.

## Installation

Clone the repository:

```bash
git clone https://github.com/poojaasr/IoT-Attack-and-Defense.git
cd IoT-Attack-and-Defense/IoT-attack-and-defence/IoTShield
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Configure the local MQTT broker and project environment according to the instructions in the `config/` directory and `docs/` folder.

## Testing

Run the automated tests:

```bash
pytest
```

## Documentation

Additional project documentation is available in the `docs/` directory, including:

- Architecture
- Threat Model
- Test Plan
- Demonstration Guide
- Windows Setup Guide
- Node-RED Setup Guide

## Disclaimer

This project is developed for educational and defensive cybersecurity research. All attack simulations are intended to run exclusively in controlled, isolated, and authorized testing environments.

