# keyvault

A storage service for generated secp256k1 key pairs. FastAPI + uvicorn,
Python 3.11, single process, filesystem only.

It receives a key pair, checks that the three halves agree with each other,
and writes them to disk. That is the whole job.

**It does not** query a chain, a node, an RPC endpoint or a block explorer.
It does not check balances, nonces or transaction history. It does not sign
or broadcast anything. It never asks a question — the request body is the
entire input. The test suite asserts this from the AST: no network module is
imported anywhere in the service, and the only URL in the code is a localhost
example.

## Contract

```
POST /store    Authorization: Bearer <TOKEN>
               body: {"address":"0x<40 hex>",
                      "pubkey":"0x04<128 hex>",
                      "privkey":"0x<64 hex>",
                      "source":"trustwallet_mt19937",
                      "note":"optional"}

  201  {"stored":"new"}        first time this address is seen
  200  {"stored":"duplicate"}  same address, same private key
  200  {"stored":"conflict"}   same address, DIFFERENT private key -- both
                               records are kept
  422  shape error, or the round-trip check failed; nothing is written
  401  missing or wrong token
  503  no token configured in the environment

GET  /health   {"ok":true,"count":N}
GET  /list     {"count":N,"addresses":[...]}      no auth
GET  /count    {"count":N}
GET  /         the contract summary and one curl example
```

The round-trip check is the core of it:

1. **shapes** — address is 40 hex, privkey is 64 hex, pubkey is `0x04` + 128 hex.
2. **address** — derive the address from the private key; it must equal the
   address that was sent. Mismatch → 422 with both values.
3. **pubkey** — derive the public key from the private key; it must equal the
   pubkey that was sent. Mismatch → 422 with both values.

## Storage

`master_keys/`, created on boot if it is absent, beside the code:

| file | contents |
|---|---|
| `<address>.json` | the full record — every field plus an ISO-8601 timestamp. Holds a *list* of records, so a conflict keeps both keys in the one file. |
| `<address>.txt` | ONLY the private key, one line, `0x` + 64 hex, so it pastes straight into MetaMask. |
| `index.csv` | `address,source,privkey,stored_at`, append-only. |

Three rules the code enforces rather than merely documents:

- **append-only** — nothing is ever deleted; `index.csv` is opened in append
  mode and never rewritten.
- **a `.txt` is never rewritten** — it is written once, when the address is
  first seen, and left alone forever after. A conflicting key therefore does
  not clobber the first one.
- **a conflict keeps both** — the second record is added to the address's
  `.json` and gets its own row in `index.csv`. The first `.txt` keeps the
  first key.

`master_keys/` is in `.gitignore`. It holds private keys in plaintext by
design; it must never be committed.

## Running it

```bash
pip install -r requirements.txt

export MASTER_KEYS_TOKEN='...'          # the token is read from the env,
                                        # never from the code
python -m uvicorn app:app --host 127.0.0.1 --port 8000
```

`TOKEN` is accepted as a fallback name for the same variable. If neither is
set, the service still starts and the read endpoints still work, but every
write is refused with 503 — it will not store a key for anyone who shows up
without a token configured.

One curl:

```bash
curl -sS -X POST http://127.0.0.1:8000/store \
  -H "Authorization: Bearer $MASTER_KEYS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"address":"0x...","pubkey":"0x04...","privkey":"0x...","source":"trustwallet_mt19937"}'
```

## Tests

```bash
python -m pytest tests.py -v
```

30 tests, in six groups:

| group | what it holds the service to |
|---|---|
| A | the crypto primitives against published Keccak and address vectors |
| B | the crypto against **eth_keys**, an independent implementation — two implementations, one answer |
| C | every status code the contract promises, end to end over HTTP |
| D | the append-only rules: `index.csv` grows and is never rewritten, a `.txt` is never rewritten, a conflict keeps both |
| E | the auth rules: no token configured, wrong token, missing header |
| F | the negative guarantee: no network module imported, no chain call, no non-local URL |

The suite runs against a temporary `master_keys/`, never the real one, so
running it cannot touch stored keys.

```bash
python acceptance.py --base http://127.0.0.1:8000
```

runs the four acceptance steps against a live server and prints every
request, response and file listing.

## Layout

| file | role |
|---|---|
| `app.py` | the FastAPI app: routes, auth, the round-trip check |
| `storage.py` | the filesystem store and its append-only rules |
| `evm_crypto.py` | secp256k1 arithmetic (stdlib only) |
| `keccak.py` | Keccak-256, vendored from this workspace's verified implementation |
| `tests.py` | the test suite |
| `acceptance.py` | the live acceptance runner |

## A note on the crypto

The service derives points with plain affine double-and-add rather than a
windowed ladder. That is slower, but this service handles a handful of
requests, not millions, and the code stays short enough to read. Keccak-256
is vendored from the implementation the rest of this workspace already uses,
with its published-vector selftest attached, so there is one sponge rather
than two that could drift apart.
