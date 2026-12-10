# keyvault

A storage service for generated secp256k1 key pairs, with a cover page in
front of it. FastAPI + uvicorn, Python 3.11, single process, filesystem only.

It receives a key pair, checks that the halves agree with each other, and
writes them to disk — **raw**, exactly as they arrived. That is the whole
job.

**It does not** query a chain, a node, an RPC endpoint or a block explorer.
It does not check balances, nonces or transaction history. It does not sign
or broadcast anything. It never asks a question — the request body is the
entire input. The test suite asserts this from the AST: no network module is
imported anywhere in the service, and the only URL in the code is a localhost
example.

## The live endpoint

| what | where |
|---|---|
| cover page | `https://keypairvault.onrender.com/ui/` |
| API base | `https://keypairvault.onrender.com` |
| API docs | `https://keypairvault.onrender.com/docs` |

Login for the board is `1NESS` / `072316` (override with `VAULT_USERNAME` /
`VAULT_PASSWORD`).

## Contract

```
POST /store       Authorization: Bearer <TOKEN>
                  body: pubkey, privkey?, address?, balance?, chain?,
                        source, note?

  201  {"stored":"new"}        first time this address is seen
  200  {"stored":"duplicate"}  same key, same balance and chain
  200  {"stored":"revision"}   same key, NEW balance or chain -- the new
                               reading is appended, nothing is overwritten
  200  {"stored":"conflict"}   a DIFFERENT key for a known address -- both
                               records are kept
  422  shape error, or the round-trip check failed; nothing is written
  401  missing or wrong token
  503  no token configured in the environment

POST /derive      body: {"pubkey":"0x04..."}  ->  {"pubkey":...,"address":...}
                  no auth: a public key and its address are both public

POST /auth/login  body: {"username":"...","password":"..."}
                  -> {"token":"...","expires_in":28800}
                  401 on wrong credentials; the password is compared in
                  memory and then forgotten

GET  /board       Authorization: Bearer <session token or TOKEN>
                  -> {"count":N,"keys":[...],"records":[...],"addresses":[...]}
                     "keys" is one entry per key pair, carrying the LATEST
                     balance and chain (a revision appends a reading, and the
                     newest one is the current one) plus "readings", the
                     number of readings on file
                     "records" is the whole history, oldest first
                     the private key is in both exactly as it was stored

GET  /health      {"ok":true,"count":N}                    no auth
GET  /list        {"count":N,"addresses":[...]}            no auth
GET  /count       {"count":N}                              no auth
GET  /ui/         the cover page and the vault board       no auth
GET  /            the contract summary and one curl example
```

### How to format the body you send

`POST /store` takes **JSON**. Two fields are required, the rest are
optional:

```json
{
  "pubkey":  "0x04<128 hex characters>",
  "source":  "trustwallet_mt19937",
  "privkey": "0x<64 hex characters>",
  "address": "0x<40 hex characters>",
  "balance": "1.25",
  "chain":   "ethereum",
  "note":    "free text"
}
```

| field | required | shape | what it means |
|---|---|---|---|
| `pubkey` | **yes** | `0x04` + 128 hex | the uncompressed SEC1 public key |
| `source` | **yes** | any string | where the key came from |
| `privkey` | no | `0x` + 64 hex | the private key; stored raw, and written to the `.txt` |
| `address` | no | `0x` + 40 hex | checked against the derived address; derived if you omit it |
| `balance` | no | any string | **your** number, stored as the string you sent |
| `chain` | no | any string | **your** chain name, stored as you sent it |
| `note` | no | any string | free text |

Rules, in the order they are checked:

1. **shapes** — the public key is `0x04` + 128 hex; a private key, if you
   send one, is `0x` + 64 hex and inside `[1, n-1]`; an address, if you send
   one, is `0x` + 40 hex.
2. **the address** — the address is *derived* from the public key. If you
   also sent an `address`, it must equal the derived one. Mismatch → 422
   with both values.
3. **the private key** — if you sent one, its public key must be exactly the
   `pubkey` you sent. Mismatch → 422 with both values.

`balance` and `chain` are **yours**. The service stores the strings you send
and never goes looking for them; it will not call a chain to check.

A record may arrive with a public key only. It is stored, it appears on the
board, and no `.txt` is written for it — there is no private key to paste
anywhere. If the private key turns up later, that is a **revision**: it is
appended, and the `.txt` appears then.

### One curl, end to end

```bash
curl -sS -X POST https://keypairvault.onrender.com/store \
  -H "Authorization: Bearer $MASTER_KEYS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
        "pubkey":  "0x04<128 hex>",
        "privkey": "0x<64 hex>",
        "balance": "1.25",
        "chain":   "ethereum",
        "source":  "trustwallet_mt19937"
      }'
```

## Storage

`master_keys/`, created on boot if it is absent, beside the code. On a
deployed service, `KEYS_DIR` points it at a mounted disk instead, so the
keys survive a redeploy.

| file | contents |
|---|---|
| `<address>.json` | the full record — every field plus an ISO-8601 timestamp. Holds a *list* of records, so a conflict keeps both keys in the one file. |
| `<address>.txt` | ONLY the private key, one line, `0x` + 64 hex, so it pastes straight into MetaMask. Written only when a private key is present. |
| `index.csv` | `address,source,privkey,stored_at`, append-only. |

Four rules the code enforces rather than merely documents:

- **append-only** — nothing is ever deleted; `index.csv` is opened in append
  mode and never rewritten.
- **a `.txt` is never rewritten** — it is written once, when the address is
  first seen with a private key, and left alone forever after. A conflicting
  key therefore does not clobber the first one.
- **a revision is appended** — a new balance or chain adds a record to the
  address's `.json`; the earlier reading is kept.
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

Environment variables:

| variable | default | what it does |
|---|---|---|
| `MASTER_KEYS_TOKEN` / `TOKEN` | unset | the write token; writes are refused without it |
| `VAULT_USERNAME` | `1NESS` | the board login |
| `VAULT_PASSWORD` | `072316` | the board password |
| `VAULT_SESSION_SECRET` | derived from the write token | signs the board session tokens |
| `KEYS_DIR` | `master_keys/` beside the code | where the keys are written |

## Deploying on Render

The service is deployed at `https://keypairvault.onrender.com`. A
`render.yaml` blueprint in the repo root reproduces it:

```yaml
buildCommand: pip install -r requirements.txt
startCommand: uvicorn app:app --host 0.0.0.0 --port $PORT
```

Set `MASTER_KEYS_TOKEN` in the service's environment. The vault writes to
`/var/data/master_keys` (a persistent disk), because the build directory
does not survive a redeploy.

## Tests

```bash
python -m pytest tests.py -v
```

48 tests, in seven groups:

| group | what it holds the service to |
|---|---|
| A | the crypto primitives against published Keccak and address vectors |
| B | the crypto against **eth_keys**, an independent implementation — two implementations, one answer |
| C | every status code the contract promises, end to end over HTTP |
| D | the append-only rules: `index.csv` grows and is never rewritten, a `.txt` is never rewritten, a conflict keeps both |
| E | the auth rules: no token configured, wrong token, missing header |
| F | the negative guarantee: no network module imported, no chain call, no non-local URL |
| G | the vault contract: derive, login, board, the raw key on the board, a public-key-only record with no `.txt`, the cover page, and no CDN in the page |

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
| `app.py` | the FastAPI app: routes, auth, the round-trip check, the sessions |
| `storage.py` | the filesystem store and its append-only rules |
| `evm_crypto.py` | secp256k1 arithmetic (stdlib only) |
| `keccak.py` | Keccak-256, vendored from this workspace's verified implementation |
| `web/index.html` | the cover page: the CSS-3D lock and the board |
| `web/style.css` | the lock, the page, the board — no CDN, no build step |
| `web/app.js` | the unlock, the session, the board rendering |
| `tests.py` | the test suite |
| `acceptance.py` | the live acceptance runner |

## A note on the crypto

The service derives points with plain affine double-and-add rather than a
windowed ladder. That is slower, but this service handles a handful of
requests, not millions, and the code stays short enough to read. Keccak-256
is vendored from the implementation the rest of this workspace already uses,
with its published-vector selftest attached, so there is one sponge rather
than two that could drift apart.
