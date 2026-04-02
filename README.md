# Deception-Based Security Mechanism — Documentation

## Overview

This system implements a **honeypot / deception-based intrusion detection** framework in Python. It plants three decoy traps that look legitimate but serve no real operational purpose. Any interaction with them is treated as a security incident and triggers an alert.

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│              HONEYPOT SECURITY SYSTEM                   │
│                                                         │
│  ┌──────────────────┐   ┌──────────────────────────┐    │
│  │  Fake Login      │   │  Dummy REST API          │    │
│  │  Portal :5001    │   │  :5002                   │    │
│  │  (Trap 1)        │   │  (Trap 2)                │    │
│  └────────┬─────────┘   └────────────┬─────────────┘    │
│           │                          │                  │
│           └──────────┬───────────────┘                  │
│                      ▼                                  │
│              ┌───────────────┐                          │
│              │ Alert Engine  │◄── Canary File           │
│              │ (record_alert)│    Watcher (Trap 3)      │
│              └──────┬────────┘                          │
│                     │                                   │
│          ┌──────────┴──────────┐                        │
│          ▼                     ▼                        │
│   honeypot_alerts.log   Dashboard :5000                 │
│   (persistent log)      (live UI)                       │
└─────────────────────────────────────────────────────────┘
```

---

## Traps Implemented

### Trap 1 — Fake Login Portal (port 5001)

**Design:** A realistic corporate internal portal login page styled to look like a real employee SSO system. It accepts any username/password.

**What triggers an alert:**
| Action | Severity |
|---|---|
| Any GET visit to the page | MEDIUM |
| Submitting any credentials (POST) | CRITICAL |

**Detection logic:** Since no legitimate user should ever know this URL exists (it is never advertised), *any* visit is inherently suspicious. A credential submission is treated as a CRITICAL event because it means the attacker obtained what they believe to be valid login credentials and is actively trying to use them.

**Response:** Returns HTTP 403 with an "invalid credentials" message (never reveals it is a trap). The attacker learns nothing useful.

---

### Trap 2 — Dummy REST API (port 5002)

**Design:** A convincing internal REST API that exposes endpoints like `/api/v1/users`, `/api/v1/data/export`, and `/api/v1/admin/shell`. It returns realistic-looking (but fake) JSON data.

**What triggers an alert:**
| Endpoint | Action | Severity |
|---|---|---|
| `GET /` | Probing/discovery | LOW |
| `GET /api/v1/users` | User enumeration | HIGH |
| `GET/PUT/DELETE /api/v1/users/<id>` | Targeted user access | HIGH |
| `POST /api/v1/data/export` | Data exfiltration attempt | CRITICAL |
| `POST /api/v1/admin/shell` | Remote code execution attempt | CRITICAL |

**Detection logic:** This API is not linked from anywhere and is not part of any normal workflow. Any call to it indicates port scanning, credential reuse, or exploitation of leaked documentation.

---

### Trap 3 — Canary File (filesystem)

**Design:** A file named `secret_credentials.txt` is planted in the working directory. It contains fake but realistic-looking database credentials and API keys. The name and content are crafted to attract an attacker who has gained filesystem access.

**What triggers an alert:**
| Event | Severity |
|---|---|
| File read / accessed | HIGH |
| File modified | CRITICAL |
| File deleted | CRITICAL |

**Detection logic:** Uses Python's `watchdog` library to watch the filesystem. Since the file has no legitimate read/write consumers, *any* OS-level touch event is malicious. If deleted, the file is automatically re-planted.

---

## Alert Engine

All three traps feed into a single `record_alert()` function that:

1. **Appends** the alert to an in-memory list (for the live dashboard)
2. **Writes** a structured log entry to `honeypot_alerts.log` (persistent)
3. **Prints** a colour-coded console banner immediately

### Alert structure
```json
{
  "id": 7,
  "timestamp": "2025-01-15 14:32:01",
  "trap": "FAKE_LOGIN_PORTAL",
  "severity": "CRITICAL",
  "details": {
    "event": "CREDENTIAL_SUBMISSION",
    "ip": "192.168.1.42",
    "geo": "LAN / localhost",
    "username": "admin",
    "pw_hash": "5f4dcc3b5aa7...",
    "user_agent": "Mozilla/5.0 ..."
  }
}
```

### Severity levels
| Level | Meaning |
|---|---|
| LOW | Passive reconnaissance (page visit, root probe) |
| MEDIUM | Suspicious but not yet harmful |
| HIGH | Active enumeration or data access |
| CRITICAL | Exfiltration, credential theft, or RCE attempt |

---

## Live Dashboard (port 5000)

- Auto-refreshes every 5 seconds
- Shows total alert counts broken down by severity
- Displays a full sortable alert log with trap name, severity pill, timestamp, and all metadata
- Also exposes `GET /api/alerts` as JSON for integration with SIEM tools

---

## Files

| File | Purpose |
|---|---|
| `honeypot_main.py` | Main system — run this first |
| `honeypot_test_simulator.py` | Simulates attacker interactions for testing |
| `requirements.txt` | Python dependencies |
| `honeypot_alerts.log` | Auto-created persistent log |
| `secret_credentials.txt` | Auto-created canary file (trap) |

---

## Setup & Usage

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Start the honeypot system (Terminal 1)
python honeypot_main.py

# 3. Run the attack simulator (Terminal 2)
python honeypot_test_simulator.py

# 4. View the live dashboard
open http://localhost:5000
```

---

## Ethical & Legal Notice

This system is intended for use **only on networks and systems you own or have explicit written permission to monitor**. Deploying honeypots on unauthorized networks may violate computer fraud laws. Always obtain proper authorization before deployment.