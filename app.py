"""app.py -- the keyvault storage service (FastAPI + uvicorn, single process).

The contract, in one place:

    POST /store    Authorization: Bearer <TOKEN>
                   body: address, pubkey, privkey, source, note?
                   -> 201 {"stored":"new"}
                   -> 200 {"stored":"duplicate"}   same key, same address
                   -> 200 {"stored":"conflict"}    DIFFERENT key, same address;
                                                  both are kept
                   -> 422                        shape or round-trip mismatch;
                                                  nothing is written
    GET  /health   -> {"ok":true,"count":N}
    GET  /list     -> every stored address, no auth
    GET  /count    -> {"count":N}
    GET  /         -> the contract summary and one curl example

What this service does NOT do, by design and not by omission:

  * It never queries a chain, a node, an RPC endpoint or a block explorer.
  * It never checks a balance, a nonce, a transaction history or any other
    on-chain state.
  * It never signs anything and never broadcasts anything.
  * It never asks a question.  The request body is the whole input.

The only thing it does with a key pair is check that the three halves agree
with each other -- privkey -> pubkey, privkey -> address -- and then write
the bytes to disk.

The token comes from the environment (MASTER_KEYS_TOKEN, or TOKEN).  It is
never written into this file, and if it is missing the service refuses to
store anything rather than storing it for anybody.
"""
from __future__ import annotations

import logging
import os
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

import evm_crypto
from storage import (ADDRESS_RE, PRIVKEY_RE, PUBKEY_RE, KeyStore,
                     StorageError, utc_now_iso)

LOG = logging.getLogger("keyvault")

#: Where the keys live: master_keys/ beside this file.
KEYS_DIR = Path(__file__).resolve().parent / "master_keys"

#: The env var names the token may be read from, in order of preference.
TOKEN_ENV_VARS = ("MASTER_KEYS_TOKEN", "TOKEN")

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
    """The body of POST /store.  Shapes are checked field by field below."""

    address: str = Field(..., description="0x + 40 hex characters")
    pubkey: str = Field(..., description="0x04 + 128 hex characters")
    privkey: str = Field(..., description="0x + 64 hex characters")
    source: str = Field("", description="where the key came from")
    note: str | None = Field(None, description="free text, optional")


def _hex_to_int(value: str, what: str) -> int:
    try:
        return int(value, 16)
    except ValueError:
        raise StorageError("invalid_%s" % what,
                           "%s is not valid hex" % what)


def validate_and_derive(req: StoreRequest) -> dict:
    """Check the shapes, then re-derive the address and pubkey from the key.

    Order matters, and it is the order the contract states:
      1. shapes          -- address 40 hex, privkey 64 hex, pubkey 0x04+128
      2. round-trip      -- derive the address from the privkey; it must
                           equal the address that was sent
      3. round-trip      -- derive the pubkey from the privkey; it must
                           equal the pubkey that was sent

    A mismatch is a 422 and NOTHING is written.
    """
    address = (req.address or "").strip()
    pubkey = (req.pubkey or "").strip()
    privkey = (req.privkey or "").strip()

    if not ADDRESS_RE.match(address):
        raise StorageError("invalid_address",
                           "address must be 0x followed by 40 hex characters")
    if not PRIVKEY_RE.match(privkey):
        raise StorageError("invalid_privkey",
                           "privkey must be 0x followed by 64 hex characters")
    if not PUBKEY_RE.match(pubkey):
        raise StorageError("invalid_pubkey",
                           "pubkey must be 0x04 followed by 128 hex characters")

    d = _hex_to_int(privkey, "privkey")
    if d == 0 or d >= evm_crypto.N:
        raise StorageError("invalid_privkey",
                           "privkey is not in the range [1, n-1]")

    # 2. derive the address from the private key and compare
    derived_address = evm_crypto.hex_address(
        evm_crypto.address_bytes_from_privkey(d))
    if derived_address != address.lower():
        raise StorageError(
            "address_mismatch",
            "the address does not match the private key",
            {"address": address, "derived_address": derived_address,
             "privkey": privkey})

    # 3. derive the public key from the private key and compare
    derived_pubkey = "0x" + evm_crypto.pubkey_bytes(d).hex()
    if derived_pubkey != pubkey.lower():
        raise StorageError(
            "pubkey_mismatch",
            "the public key does not match the private key",
            {"pubkey": pubkey, "derived_pubkey": derived_pubkey,
             "privkey": privkey})

    return {
        "address": derived_address,
        "pubkey": derived_pubkey,
        "privkey": privkey.lower(),
        "source": (req.source or "").strip(),
        "note": req.note,
        "stored_at": utc_now_iso(),
    }


# ----------------------------------------------------------------- endpoints
@app.post("/store")
def store_key(payload: StoreRequest,
              authorization: str | None = Header(default=None)) -> JSONResponse:
    """Verify a key pair and store it.

    201 new / 200 duplicate / 200 conflict / 422 mismatch.
    """
    _require_token(authorization)

    try:
        record = validate_and_derive(payload)
    except StorageError as exc:
        LOG.warning("store rejected address=%s code=%s: %s",
                    payload.address, exc.code, exc.message)
        body = {"error": exc.code, "message": exc.message}
        body.update(exc.detail)
        return JSONResponse(status_code=422, content=body)

    result = store.store(record)
    LOG.info("store address=%s source=%s result=%s",
             result["address"], record.get("source") or "-",
             result["stored"])
    status = 201 if result["stored"] == "new" else 200
    return JSONResponse(status_code=status, content=result)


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
        "version": "1.0.0",
        "purpose": "Store generated secp256k1 key pairs after checking that "
                   "the address, public key and private key agree with each "
                   "other.",
        "does_not": [
            "query a chain, node, RPC endpoint or block explorer",
            "check balances, nonces or transaction history",
            "sign or broadcast anything",
        ],
        "storage": {
            "root": str(KEYS_DIR),
            "layout": {
                "<address>.json": "full record: every field plus an ISO "
                                  "timestamp; holds a list of records so a "
                                  "conflict keeps both keys",
                "<address>.txt": "the private key only, one line, 0x + 64 hex",
                "index.csv": "address,source,privkey,stored_at (append-only)",
            },
            "rules": ["append-only", "never delete",
                      "never rewrite an existing .txt"],
        },
        "auth": {
            "scheme": "Authorization: Bearer <TOKEN>",
            "env": list(TOKEN_ENV_VARS),
            "note": "the token is read from the environment; it is never in "
                    "the code, and writes are refused when it is unset",
        },
        "endpoints": {
            "POST /store": {"auth": "bearer",
                            "body": ["address", "pubkey", "privkey", "source",
                                     "note?"],
                            "returns": ["201 new", "200 duplicate",
                                        "200 conflict", "422 mismatch"]},
            "GET /health": {"auth": "none",
                            "returns": '{"ok":true,"count":N}'},
            "GET /list": {"auth": "none",
                          "returns": "every stored address"},
            "GET /count": {"auth": "none", "returns": '{"count":N}'},
        },
        "example": {
            "curl": ("curl -sS -X POST http://127.0.0.1:8000/store "
                     "-H \"Authorization: Bearer $MASTER_KEYS_TOKEN\" "
                     "-H \"Content-Type: application/json\" "
                     "-d '{\"address\":\"0x...\",\"pubkey\":\"0x04...\","
                     "\"privkey\":\"0x...\",\"source\":\"trustwallet_mt19937\"}'"),
        },
    }
