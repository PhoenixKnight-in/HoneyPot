"""
=============================================================================
HONEYPOT TEST SIMULATOR
Simulates attacker interactions against all three traps so you can see
alerts fire without needing a real attacker.
=============================================================================
Run AFTER honeypot_main.py is running:
    python honeypot_test_simulator.py
=============================================================================
"""

import time
import requests
import os

BASE_LOGIN = "http://localhost:5001"
BASE_API   = "http://localhost:5002"
CANARY     = "secret_credentials.txt"

SEP = "─" * 55

def banner(msg):
    print(f"\n{SEP}")
    print(f"  {msg}")
    print(SEP)

def run_tests():
    print("\n" + "="*55)
    print("  HONEYPOT ATTACK SIMULATOR")
    print("="*55)
    print("  Simulating attacker interactions …\n")
    time.sleep(1)

    # ── Test 1: Visit fake login page ───────────────────────────────────────
    banner("TEST 1 — Visiting fake login portal (GET)")
    try:
        r = requests.get(BASE_LOGIN, timeout=5)
        print(f"  Status: {r.status_code}  (expected 200)")
    except Exception as e:
        print(f"  [!] Could not connect: {e}")
    time.sleep(1)

    # ── Test 2: Submit fake credentials ─────────────────────────────────────
    banner("TEST 2 — Submitting stolen credentials (POST)")
    try:
        r = requests.post(BASE_LOGIN,
                          data={"username": "admin", "password": "P@ssw0rd!"},
                          timeout=5, allow_redirects=False)
        print(f"  Status: {r.status_code}  (expected 403)")
    except Exception as e:
        print(f"  [!] Could not connect: {e}")
    time.sleep(1)

    # ── Test 3: Probe API root ───────────────────────────────────────────────
    banner("TEST 3 — Probing dummy API root (GET /)")
    try:
        r = requests.get(BASE_API + "/", timeout=5)
        print(f"  Status: {r.status_code}")
        print(f"  Body  : {r.text[:80]} …")
    except Exception as e:
        print(f"  [!] Could not connect: {e}")
    time.sleep(1)

    # ── Test 4: Enumerate users ──────────────────────────────────────────────
    banner("TEST 4 — Enumerating user list (GET /api/v1/users)")
    try:
        r = requests.get(BASE_API + "/api/v1/users", timeout=5)
        print(f"  Status: {r.status_code}")
        print(f"  Body  : {r.text[:120]} …")
    except Exception as e:
        print(f"  [!] Could not connect: {e}")
    time.sleep(1)

    # ── Test 5: Attempt data export ──────────────────────────────────────────
    banner("TEST 5 — Attempting data export (POST /api/v1/data/export)")
    try:
        r = requests.post(BASE_API + "/api/v1/data/export",
                          json={"format": "csv", "all": True},
                          timeout=5)
        print(f"  Status: {r.status_code}  (expected 202)")
        print(f"  Body  : {r.text[:80]} …")
    except Exception as e:
        print(f"  [!] Could not connect: {e}")
    time.sleep(1)

    # ── Test 6: Remote shell attempt ─────────────────────────────────────────
    banner("TEST 6 — Remote shell injection attempt (POST /api/v1/admin/shell)")
    try:
        r = requests.post(BASE_API + "/api/v1/admin/shell",
                          json={"cmd": "cat /etc/passwd"},
                          timeout=5)
        print(f"  Status: {r.status_code}  (expected 404)")
    except Exception as e:
        print(f"  [!] Could not connect: {e}")
    time.sleep(1)

    # ── Test 7: Access & modify canary file ──────────────────────────────────
    banner("TEST 7 — Accessing canary file (read)")
    try:
        with open(CANARY, "r") as f:
            content = f.read()
        print(f"  Read {len(content)} bytes from '{CANARY}'")
    except FileNotFoundError:
        print(f"  [!] '{CANARY}' not found — is honeypot running?")
    time.sleep(1)

    banner("TEST 8 — Modifying canary file (exfiltration simulation)")
    try:
        with open(CANARY, "a") as f:
            f.write("\n# EXFILTRATED BY ATTACKER\n")
        print(f"  Appended data to '{CANARY}'")
    except FileNotFoundError:
        print(f"  [!] '{CANARY}' not found — is honeypot running?")
    time.sleep(1)

    # ── Done ─────────────────────────────────────────────────────────────────
    print(f"\n{'='*55}")
    print("  Simulation complete!")
    print("  ► Check console for alert banners")
    print("  ► Check http://localhost:5000 for the live dashboard")
    print(f"  ► Check honeypot_alerts.log for persisted log entries")
    print(f"{'='*55}\n")


if __name__ == "__main__":
    run_tests()