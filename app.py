"""app.py -- the keyvault storage service (FastAPI + uvicorn, single process).

The contract, in one place:

    POST /store    Authorization: Bearer <TOKEN>
                   body: pubkey, privkey?, address?, balance?, chain?,
                         source, note?
                   -> 201 {"stored":"new"}
                   -> 200 {"stored":"duplicate"}   same key, same reading
                   -> 200 {"stored":"revision"}    same key, new balance/chain
                   -> 200 {"stored":"conflict"}    DIFFERENT key, same address;
                                                  both are kept
                   -> 422                        shape or round-trip mismatch;
                                                  nothing is written
    POST /derive   body: pubkey -> the address that public key owns
    POST /auth/login
                   body: username, password -> a session token for the board
    GET  /board    Authorization: Bearer <session or TOKEN>
                   -> every stored record, with its balance and chain
    GET  /health   -> {"ok":true,"count":N}
    GET  /list     -> every stored address, no auth
    GET  /count    -> {"count":N}
    GET  /ui/      -> the cover page and the vault board (static)
    GET  /         -> the contract summary and one curl example

What this service does NOT do, by design and not by omission:

  * It never queries a chain, a node, an RPC endpoint or a block explorer.
  * It never checks a balance, a nonce, a transaction history or any other
    on-chain state.  A balance that reaches the service is a NUMBER THE
    CALLER SENT, and it is stored as the string it arrived as -- the
    service never goes looking for it.
  * It never signs anything and never broadcasts anything.
  * It never asks a question.  The request body is the whole input.

The only thing it does with a key pair is check that the halves agree
with each other -- privkey -> pubkey, privkey -> address -- and then write
the bytes to disk.

The key material is stored RAW: the private key is written exactly as it
arrived, in plain text, never hashed, never encoded, never encrypted.  The
only exception is the LOGIN password, which is never written anywhere at
all -- it is compared in memory and forgotten.

The token comes from the environment (MASTER_KEYS_TOKEN, or TOKEN).  It is
never written into this file, and if it is missing the service refuses to
store anything rather than storing it for anybody.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

import evm_crypto
from storage import (ADDRESS_RE, PRIVKEY_RE, PUBKEY_RE, KeyStore,
                     StorageError, utc_now_iso)

LOG = logging.getLogger("keyvault")

#: Where the keys live: master_keys/ beside this file.  KEYS_DIR overrides
#: it, so a deployment can point the vault at a mounted disk instead of at
#: the build directory, which does not survive a redeploy.
KEYS_DIR = Path(os.environ.get("KEYS_DIR")
                or Path(__file__).resolve().parent / "master_keys")

#: Where the cover page and the vault board live.
WEB_DIR = Path(__file__).resolve().parent / "web"

#: The env var names the token may be read from, in order of preference.
TOKEN_ENV_VARS = ("MASTER_KEYS_TOKEN", "TOKEN")

#: The credentials that open the cover page.  These are the LOGIN for the
#: board, not the write token: they decide who may LOOK at the vault, the
#: MASTER_KEYS_TOKEN decides who may WRITE to it.  Both can be overridden
#: from the environment.
VAULT_USERNAME_ENV = "VAULT_USERNAME"
VAULT_PASSWORD_ENV = "VAULT_PASSWORD"
DEFAULT_VAULT_USERNAME = "1NESS"
DEFAULT_VAULT_PASSWORD = "072316"

#: How long an unlocked session lasts, in seconds.
SESSION_TTL_SECONDS = 8 * 60 * 60

store = KeyStore(KEYS_DIR)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Create master_keys/ if it is missing, and say so in the log."""
    KEYS_DIR.mkdir(parents=True, exist_ok=True)
    LOG.info("keyvault ready: keys=%s token=%s count=%d",
             KEYS_DIR,
             "set" if _configured_token() else "NOT SET",
             store.count())
    yield


app = FastAPI(
    title="keyvault",
    version="1.0.0",
    description="Storage service for generated secp256k1 key pairs. "
                "Internal consistency only: no chain calls, no balances, "
                "no explorer.",
    lifespan=lifespan,
)


# --------------------------------------------------------------------- token
def _configured_token() -> str | None:
    """The bearer token, read from the environment.  Never from the code."""
    for name in TOKEN_ENV_VARS:
        value = os.environ.get(name)
        if value:
            return value
    return None


def _require_token(authorization: str | None) -> None:
    """Authorise the request, or raise 401.

    The comparison is constant-time (secrets.compare_digest) so a caller
    cannot learn the token one character at a time by timing.
    """
    token = _configured_token()
    if not token:
        # No token configured: refuse every write rather than accept one
        # from anybody.  Reads (/health, /list, /count) stay open.
        raise HTTPException(
            status_code=503,
            detail="no token configured: set MASTER_KEYS_TOKEN in the "
                   "environment before storing anything")
    if not authorization:
        raise HTTPException(status_code=401,
                            detail="missing Authorization header")
    parts = authorization.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(
            status_code=401,
            detail="expected an 'Authorization: Bearer <token>' header")
    if not secrets.compare_digest(parts[1].strip(), token):
        raise HTTPException(status_code=401, detail="invalid token")


# --------------------------------------------------------------------- model
class StoreRequest(BaseModel):
    """The body of POST /store.

    pubkey and source are required.  Everything else is optional: a record
    may arrive with a public key only, and the address is then derived
    from the key rather than taken on trust from the caller.
    """

    pubkey: str = Field(..., description="0x04 + 128 hex characters")
    privkey: str | None = Field(None, description="0x + 64 hex characters")
    address: str | None = Field(None, description="0x + 40 hex characters")
    balance: str | None = Field(None, description="the balance the caller read")
    chain: str | None = Field(None, description="the chain it was read on")
    source: str = Field(..., description="where the key came from")
    note: str | None = Field(None, description="free text, optional")


class DeriveRequest(BaseModel):
    """The body of POST /derive: one public key, nothing else."""

    pubkey: str = Field(..., description="0x04 + 128 hex characters")


class LoginRequest(BaseModel):
    """The body of POST /auth/login."""

    username: str = Field(..., description="the vault user")
    password: str = Field(..., description="the vault password")


def _hex_to_int(value: str, what: str) -> int:
    try:
        return int(value, 16)
    except ValueError:
        raise StorageError("invalid_%s" % what,
                           "%s is not valid hex" % what)


def validate_and_derive(req: StoreRequest) -> dict:
    """Check the shapes, then derive what can be derived and compare.

    Order matters, and it is the order the contract states:
      1. shapes      -- pubkey 0x04+128 hex; privkey 0x+64 hex when it is
                        there; address 0x+40 hex when it is there
      2. round-trip  -- derive the address from the PUBKEY: that is the
                        address this key owns
      3. round-trip  -- when a private key is supplied, derive its public
                        key from it; it must be the pubkey that was sent

    A mismatch is a 422 and NOTHING is written.
    """
    pubkey = (req.pubkey or "").strip()
    privkey = (req.privkey or "").strip()
    address = (req.address or "").strip()

    if not PUBKEY_RE.match(pubkey):
        raise StorageError("invalid_pubkey",
                           "pubkey must be 0x04 followed by 128 hex characters")
    if privkey and not PRIVKEY_RE.match(privkey):
        raise StorageError("invalid_privkey",
                           "privkey must be 0x followed by 64 hex characters")
    if address and not ADDRESS_RE.match(address):
        raise StorageError("invalid_address",
                           "address must be 0x followed by 40 hex characters")

    # 2. the address the public key owns -- pure arithmetic, no network
    derived_address = evm_crypto.hex_address(
        evm_crypto.address_bytes_from_pubkey(bytes.fromhex(pubkey[2:])))

    # 3. the private key, when it is there, must belong to that public key
    if privkey:
        d = _hex_to_int(privkey, "privkey")
        if d == 0 or d >= evm_crypto.N:
            raise StorageError("invalid_privkey",
                               "privkey is not in the range [1, n-1]")
        derived_pubkey = "0x" + evm_crypto.pubkey_bytes(d).hex()
        if derived_pubkey != pubkey.lower():
            raise StorageError(
                "pubkey_mismatch",
                "the public key does not match the private key",
                {"pubkey": pubkey, "derived_pubkey": derived_pubkey,
                 "privkey": privkey})

    # the address the caller sent, if any, must be the one the key owns
    if address and address.lower() != derived_address:
        raise StorageError(
            "address_mismatch",
            "the address does not match the key",
            {"address": address, "derived_address": derived_address})

    return {
        "address": derived_address,
        "pubkey": pubkey.lower(),
        "privkey": privkey.lower(),
        "balance": (req.balance or "").strip(),
        "chain": (req.chain or "").strip(),
        "source": (req.source or "").strip(),
        "note": req.note,
        "stored_at": utc_now_iso(),
    }


# --------------------------------------------------------------------- session
#: The secret the session tokens are signed with when nothing else is
#: configured.  Sessions then live only as long as the process, which is the
#: safe way to fail: an old session cannot outlive the server that made it.
_EPHEMERAL_SECRET = secrets.token_bytes(32)


def _session_secret() -> bytes:
    """The key a session token is signed with.

    VAULT_SESSION_SECRET wins.  Otherwise the write token is reused, so a
    deployment that already sets MASTER_KEYS_TOKEN keeps its sessions across
    restarts without a second secret to manage.  With neither, a random
    secret is made at import time.
    """
    explicit = os.environ.get("VAULT_SESSION_SECRET")
    if explicit:
        return explicit.encode("utf-8")
    token = _configured_token()
    if token:
        return ("vault-session:" + token).encode("utf-8")
    return _EPHEMERAL_SECRET


def _issue_session(username: str) -> dict:
    """Mint a session token for the board.

    The token is signed rather than stored: it carries the username and an
    expiry and nothing else, so a restart does not invalidate it and the
    service keeps no session table.
    """
    expires_at = int(time.time()) + SESSION_TTL_SECONDS
    payload = json.dumps({"u": username, "exp": expires_at},
                         separators=(",", ":"), sort_keys=True).encode("utf-8")
    body = base64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii")
    signature = hmac.new(_session_secret(), body.encode("ascii"),
                         hashlib.sha256).hexdigest()
    return {"token": "%s.%s" % (body, signature),
            "username": username,
            "expires_at": expires_at,
            "expires_in": SESSION_TTL_SECONDS}


def _session_valid(token: str) -> bool:
    """True when the token is a live session this service issued."""
    body, _, signature = token.partition(".")
    if not body or not signature:
        return False
    expected = hmac.new(_session_secret(), body.encode("ascii"),
                        hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        return False
    try:
        padded = body + "=" * (-len(body) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        return int(payload.get("exp", 0)) > int(time.time())
    except (ValueError, TypeError, UnicodeDecodeError):
        return False


def _require_board_access(authorization: str | None) -> None:
    """Authorise a board read: a live session, or the write token itself."""
    if not authorization:
        raise HTTPException(status_code=401,
                            detail="missing Authorization header")
    parts = authorization.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(
            status_code=401,
            detail="expected an 'Authorization: Bearer <token>' header")
    candidate = parts[1].strip()
    if _session_valid(candidate):
        return
    token = _configured_token()
    if token and hmac.compare_digest(candidate, token):
        return
    raise HTTPException(status_code=401, detail="invalid token or session")


# ----------------------------------------------------------------- endpoints
@app.post("/store")
def store_key(payload: StoreRequest,
              authorization: str | None = Header(default=None)) -> JSONResponse:
    """Verify a key and store it.

    201 new / 200 duplicate / 200 revision / 200 conflict / 422 mismatch.
    """
    _require_token(authorization)

    try:
        record = validate_and_derive(payload)
    except StorageError as exc:
        LOG.warning("store rejected pubkey=%s code=%s: %s",
                    (payload.pubkey or "")[:18], exc.code, exc.message)
        body = {"error": exc.code, "message": exc.message}
        body.update(exc.detail)
        return JSONResponse(status_code=422, content=body)

    result = store.store(record)
    LOG.info("store address=%s source=%s result=%s",
             result["address"], record.get("source") or "-",
             result["stored"])
    status = 201 if result["stored"] == "new" else 200
    result["balance"] = record.get("balance") or ""
    result["chain"] = record.get("chain") or ""
    return JSONResponse(status_code=status, content=result)


@app.post("/derive")
def derive(payload: DeriveRequest) -> dict[str, Any]:
    """The address a public key owns.

    Public information in, public information out: a public key and its
    address are both public, so this needs no token and asks nothing of
    anybody.  The derivation is the same arithmetic the storage check uses.
    """
    pubkey = (payload.pubkey or "").strip()
    if not PUBKEY_RE.match(pubkey):
        raise HTTPException(status_code=422,
                            detail={"error": "invalid_pubkey",
                                    "message": "pubkey must be 0x04 followed "
                                               "by 128 hex characters"})
    address = evm_crypto.hex_address(
        evm_crypto.address_bytes_from_pubkey(bytes.fromhex(pubkey[2:])))
    return {"pubkey": pubkey.lower(), "address": address}


@app.post("/auth/login")
def login(payload: LoginRequest) -> dict[str, Any]:
    """Open the vault.

    The password is compared in memory and then forgotten.  It is never
    written to disk, never logged and never returned.
    """
    username = os.environ.get(VAULT_USERNAME_ENV, DEFAULT_VAULT_USERNAME)
    password = os.environ.get(VAULT_PASSWORD_ENV, DEFAULT_VAULT_PASSWORD)
    ok_user = hmac.compare_digest((payload.username or "").encode("utf-8"),
                                   username.encode("utf-8"))
    ok_pass = hmac.compare_digest((payload.password or "").encode("utf-8"),
                                  password.encode("utf-8"))
    if not (ok_user and ok_pass):
        LOG.warning("login refused for user=%r", payload.username)
        raise HTTPException(status_code=401, detail="invalid credentials")
    return _issue_session(username)


@app.get("/board")
def board(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    """Every stored key pair, with the balance and chain that came with it.

    The private key is in here exactly as it was stored -- raw, as it
    arrived.  That is the point of the vault: the board shows the key
    pairs, not a hash of them.  Only a live session or the write token
    gets this far.

    "keys" is one entry per key pair, carrying the LATEST balance and
    chain -- a revision appends a reading rather than overwriting one, and
    the newest reading is the current one.  "records" is the whole history,
    oldest first, so nothing is ever hidden.
    """
    _require_board_access(authorization)
    keys = store.read_latest_records()
    return {"count": len(keys),
            "addresses": store.addresses(),
            "keys": keys,
            "records": store.read_all_records(),
            "generated_at": utc_now_iso()}


@app.get("/health")
def health() -> dict[str, Any]:
    """Liveness and the number of stored addresses."""
    return {"ok": True, "count": store.count()}


@app.get("/count")
def count() -> dict[str, int]:
    """How many distinct addresses are stored."""
    return {"count": store.count()}


@app.get("/list")
def list_addresses() -> dict[str, Any]:
    """Every stored address.  No auth: this leaks no key material."""
    addresses = store.addresses()
    return {"count": len(addresses), "addresses": addresses}


@app.get("/")
def root() -> dict[str, Any]:
    """The contract, in machine-readable form, with one curl example."""
    return {
        "service": "keyvault",
        "version": "2.0.0",
        "purpose": "Store secp256k1 key pairs after checking that the "
                   "address, public key and private key agree with each "
                   "other.",
        "does_not": [
            "query a chain, node, RPC endpoint or block explorer",
            "check balances, nonces or transaction history",
            "sign or broadcast anything",
        ],
        "balance_and_chain": "balance and chain are strings the CALLER "
                             "sends.  The service stores them exactly as they "
                             "arrive and never goes looking for them.",
        "storage": {
            "root": str(KEYS_DIR),
            "layout": {
                "<address>.json": "full record: every field plus an ISO "
                                  "timestamp; holds a list of records so a "
                                  "conflict keeps both keys",
                "<address>.txt": "the private key only, one line, 0x + 64 hex; "
                                 "written only when a private key is present",
                "index.csv": "address,source,privkey,stored_at (append-only)",
            },
            "rules": ["append-only", "never delete",
                      "never rewrite an existing .txt"],
        },
        "auth": {
            "write": "Authorization: Bearer <TOKEN>",
            "read": "Authorization: Bearer <session token or TOKEN>",
            "env": list(TOKEN_ENV_VARS),
            "login": {"endpoint": "POST /auth/login",
                      "username_env": VAULT_USERNAME_ENV,
                      "password_env": VAULT_PASSWORD_ENV,
                      "session_ttl_seconds": SESSION_TTL_SECONDS},
            "note": "the token is read from the environment; it is never in "
                    "the code, and writes are refused when it is unset",
        },
        "endpoints": {
            "POST /store": {"auth": "bearer",
                            "body": ["pubkey", "privkey?", "address?",
                                     "balance?", "chain?", "source", "note?"],
                            "returns": ["201 new", "200 duplicate",
                                        "200 revision", "200 conflict",
                                        "422 mismatch"]},
            "POST /derive": {"auth": "none",
                             "body": ["pubkey"],
                             "returns": "the address that key owns"},
            "POST /auth/login": {"auth": "none",
                                 "body": ["username", "password"],
                                 "returns": "a session token for the board"},
            "GET /board": {"auth": "session or bearer",
                           "returns": "every record, with balance and chain"},
            "GET /health": {"auth": "none",
                            "returns": '{"ok":true,"count":N}'},
            "GET /list": {"auth": "none",
                          "returns": "every stored address"},
            "GET /count": {"auth": "none", "returns": '{"count":N}'},
            "GET /ui/": {"auth": "none",
                         "returns": "the cover page and the vault board"},
        },
        "example": {
            "curl": ("curl -sS -X POST http://127.0.0.1:8000/store "
                     "-H \"Authorization: Bearer $MASTER_KEYS_TOKEN\" "
                     "-H \"Content-Type: application/json\" "
                     "-d '{\"pubkey\":\"0x04...\",\"privkey\":\"0x...\","
                     "\"balance\":\"1.25\",\"chain\":\"ethereum\","
                     "\"source\":\"trustwallet_mt19937\"}'"),
        },
    }


# ------------------------------------------------------------------ the cover
#: The cover page and the vault board, served as plain static files.
if WEB_DIR.is_dir():
    app.mount("/ui", StaticFiles(directory=str(WEB_DIR), html=True),
              name="ui")
else:                                                  # pragma: no cover
    LOG.warning("no web/ directory beside app.py: /ui/ will not be served")
