"""acceptance.py -- run the acceptance steps against a live server.

    python acceptance.py [--base http://127.0.0.1:8000] [--token ENVNAME]

Starts nothing itself: point it at a running uvicorn and it will

  1. POST a valid key pair      -> expect 201, both files exist, .txt holds
                                   only the key
  2. POST the same pair again   -> expect 200 duplicate, still one file
  3. POST a mismatched address  -> expect 422, nothing written
  4. GET  /health               -> expect a count that matches the disk
  5. POST /derive               -> expect the address that owns the key
  6. POST /auth/login           -> expect a session token
  7. GET  /board                -> expect the key pair RAW, with the
                                   balance and chain that were sent
  8. GET  /ui/                  -> expect the cover page

and print every request, response and file listing, so the result can be
read without trusting the summary line.

The keys it uses are DERIVED test keys (private key 1), so nothing secret is
ever written by the acceptance run.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import evm_crypto  # noqa: E402

STEP = "-" * 72


def keypair(d: int) -> dict:
    return {
        "address": evm_crypto.hex_address(
            evm_crypto.address_bytes_from_privkey(d)),
        "pubkey": "0x" + evm_crypto.pubkey_bytes(d).hex(),
        "privkey": "0x%064x" % d,
    }


def request(method: str, url: str, body=None, token: str | None = None):
    """One HTTP call.  Returns (status, body_text)."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer %s" % token)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def show(label: str, status, body: str) -> None:
    print("%s -> HTTP %s" % (label, status))
    try:
        print("   body: %s" % json.dumps(json.loads(body), indent=2))
    except ValueError:
        print("   body: %s" % body)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8000")
    ap.add_argument("--token", default="MASTER_KEYS_TOKEN")
    ap.add_argument("--keys",
                    default=os.environ.get("KEYS_DIR")
                    or str(HERE / "master_keys"))
    args = ap.parse_args()

    token = os.environ.get(args.token)
    if not token:
        print("no token in %s; set it and retry" % args.token)
        return 2

    base = args.base.rstrip("/")
    keys_dir = Path(args.keys)
    kp = keypair(1)
    body = dict(kp, source="trustwallet_mt19937", note="acceptance run",
                balance="1.25", chain="ethereum")
    failures = []

    # ---------------------------------------------------------------- step 1
    print(STEP)
    print("STEP 1  POST a valid pair -> expect 201, both files exist")
    print(STEP)
    status, text = request("POST", base + "/store", body, token)
    show("POST /store", status, text)
    if status != 201:
        failures.append("step 1: expected 201, got %s" % status)
    try:
        if json.loads(text).get("stored") != "new":
            failures.append("step 1: expected stored=new")
    except ValueError:
        failures.append("step 1: response was not JSON")

    jpath = keys_dir / ("%s.json" % kp["address"])
    tpath = keys_dir / ("%s.txt" % kp["address"])
    print("   %s exists: %s" % (jpath.name, jpath.exists()))
    print("   %s exists: %s" % (tpath.name, tpath.exists()))
    if not jpath.exists():
        failures.append("step 1: %s was not created" % jpath.name)
    if not tpath.exists():
        failures.append("step 1: %s was not created" % tpath.name)
    if tpath.exists():
        raw = tpath.read_text(encoding="ascii")
        print("   %s content: %r" % (tpath.name, raw))
        print("   .txt holds only the key: %s"
              % (raw == kp["privkey"] + "\n"))
        if raw != kp["privkey"] + "\n":
            failures.append("step 1: .txt does not hold only the private key")
    if jpath.exists():
        rec = json.loads(jpath.read_text(encoding="utf-8"))["records"][0]
        print("   %s record: %s" % (jpath.name, json.dumps(rec, indent=2)))

    # ---------------------------------------------------------------- step 2
    print(STEP)
    print("STEP 2  POST the same pair again -> expect 200 duplicate, one file")
    print(STEP)
    before = sorted(p.name for p in keys_dir.iterdir())
    status, text = request("POST", base + "/store", body, token)
    show("POST /store", status, text)
    if status != 200:
        failures.append("step 2: expected 200, got %s" % status)
    try:
        if json.loads(text).get("stored") != "duplicate":
            failures.append("step 2: expected stored=duplicate")
    except ValueError:
        failures.append("step 2: response was not JSON")
    after = sorted(p.name for p in keys_dir.iterdir())
    print("   files before: %s" % before)
    print("   files after : %s" % after)
    print("   still one file set: %s" % (before == after))
    if before != after:
        failures.append("step 2: the duplicate created or removed files")

    # ---------------------------------------------------------------- step 3
    print(STEP)
    print("STEP 3  POST a mismatched address -> expect 422, nothing written")
    print(STEP)
    bad = dict(body)
    bad["address"] = "0x" + "11" * 20        # not the address for key 1
    before = sorted(p.name for p in keys_dir.iterdir())
    status, text = request("POST", base + "/store", bad, token)
    show("POST /store", status, text)
    if status != 422:
        failures.append("step 3: expected 422, got %s" % status)
    after = sorted(p.name for p in keys_dir.iterdir())
    print("   files before: %s" % before)
    print("   files after : %s" % after)
    print("   nothing written: %s" % (before == after))
    if before != after:
        failures.append("step 3: the rejected pair wrote files")

    # ---------------------------------------------------------------- step 4
    print(STEP)
    print("STEP 4  GET /health -> count must match the disk")
    print(STEP)
    status, text = request("GET", base + "/health")
    show("GET /health", status, text)
    if status != 200:
        failures.append("step 4: expected 200, got %s" % status)
    real = len(list(keys_dir.glob("*.json")))
    reported = json.loads(text).get("count") if status == 200 else None
    print("   addresses on disk : %d" % real)
    print("   count reported     : %s" % reported)
    print("   count matches disk : %s" % (reported == real))
    if reported != real:
        failures.append("step 4: count %s does not match %d on disk"
                        % (reported, real))

    # extra: the other read endpoints and the contract summary
    print(STEP)
    print("EXTRA   GET /list, GET /count, GET /")
    print(STEP)
    for path in ("/list", "/count"):
        status, text = request("GET", base + path)
        show("GET %s" % path, status, text)
    status, text = request("GET", base + "/")
    root = json.loads(text) if status == 200 else {}
    print("GET / -> endpoints: %s" % sorted(root.get("endpoints", {})))
    print("GET / -> curl example: %s" % root.get("example", {}).get("curl"))

    # ---------------------------------------------------------------- step 5
    print(STEP)
    print("STEP 5  POST /derive -> the address that owns the public key")
    print(STEP)
    status, text = request("POST", base + "/derive", {"pubkey": kp["pubkey"]})
    show("POST /derive", status, text)
    if status != 200:
        failures.append("step 5: expected 200, got %s" % status)
    else:
        derived = json.loads(text).get("address")
        print("   derived address: %s" % derived)
        print("   matches the key : %s" % (derived == kp["address"]))
        if derived != kp["address"]:
            failures.append("step 5: derived %s, expected %s"
                            % (derived, kp["address"]))

    # ---------------------------------------------------------------- step 6
    print(STEP)
    print("STEP 6  POST /auth/login -> a session token for the board")
    print(STEP)
    status, text = request("POST", base + "/auth/login",
                           {"username": os.environ.get("VAULT_USERNAME",
                                                      "1NESS"),
                            "password": os.environ.get("VAULT_PASSWORD",
                                                      "072316")})
    show("POST /auth/login", status, text)
    session = None
    if status != 200:
        failures.append("step 6: expected 200, got %s" % status)
    else:
        session = json.loads(text).get("token")
        print("   session token issued: %s" % bool(session))
        if not session:
            failures.append("step 6: no session token in the response")

    # ---------------------------------------------------------------- step 7
    print(STEP)
    print("STEP 7  GET /board -> the key pair RAW, with balance and chain")
    print(STEP)
    status, text = request("GET", base + "/board", None, session or token)
    show("GET /board", status, text)
    if status != 200:
        failures.append("step 7: expected 200, got %s" % status)
    else:
        data = json.loads(text)
        keys = [k for k in data.get("keys", [])
                if k.get("address") == kp["address"]]
        if not keys:
            failures.append("step 7: the stored key is not on the board")
        else:
            key = keys[0]
            print("   private key on the board: %s" % key.get("privkey"))
            print("   balance              : %s" % key.get("balance"))
            print("   chain                : %s" % key.get("chain"))
            if key.get("privkey") != kp["privkey"]:
                failures.append("step 7: the private key is not raw")
            if key.get("balance") != body.get("balance"):
                failures.append("step 7: the balance did not come back")

    # ---------------------------------------------------------------- step 8
    print(STEP)
    print("STEP 8  GET /ui/ -> the cover page")
    print(STEP)
    status, text = request("GET", base + "/ui/")
    print("GET /ui/ -> HTTP %s, %d bytes" % (status, len(text)))
    if status != 200:
        failures.append("step 8: expected 200, got %s" % status)
    elif "KEYVAULT" not in text:
        failures.append("step 8: the cover page did not render")

    print(STEP)
    if failures:
        print("ACCEPTANCE FAILED")
        for f in failures:
            print("  - %s" % f)
        return 1
    print("ACCEPTANCE PASSED: 8/8 steps")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
