"""tests.py -- the acceptance suite for the keyvault service.

    python -m pytest tests.py -v

What is covered:

  A. the crypto primitives against published vectors
  B. the crypto primitives against an INDEPENDENT implementation (eth_keys),
     so a bug in our own Keccak or curve code cannot pass unnoticed
  C. every status code the contract promises, end to end over HTTP
  D. the storage rules: append-only, .txt never rewritten, conflict keeps
     both keys, index.csv grows and is never rewritten
  E. the auth rules: no token, wrong token, missing header
  F. the negative guarantee: the service imports no network client at all

The tests run against a temporary master_keys/ directory, never the real one,
so running the suite cannot touch stored keys.
"""
from __future__ import annotations

import ast
import csv
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import evm_crypto  # noqa: E402

TOKEN = "test-token-not-a-real-secret"


def _keypair(d: int) -> dict:
    """A consistent (address, pubkey, privkey) triple for private key d."""
    return {
        "address": evm_crypto.hex_address(
            evm_crypto.address_bytes_from_privkey(d)),
        "pubkey": "0x" + evm_crypto.pubkey_bytes(d).hex(),
        "privkey": "0x%064x" % d,
    }


# --------------------------------------------------------------- A and B: crypto
class TestCryptoVectors(unittest.TestCase):
    """A. published vectors."""

    def test_keccak_published_vectors(self):
        from keccak import keccak256, selftest
        self.assertTrue(selftest()["ok"])
        self.assertEqual(
            keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")

    def test_address_vectors(self):
        self.assertEqual(
            evm_crypto.hex_address(evm_crypto.address_bytes_from_privkey(1)),
            "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf")
        self.assertEqual(
            evm_crypto.hex_address(evm_crypto.address_bytes_from_privkey(2)),
            "0x2b5ad5c4795c026514f8317c7a215e218dccd6cf")

    def test_pubkey_is_uncompressed_sec1(self):
        pub = evm_crypto.pubkey_bytes(1)
        self.assertEqual(len(pub), 65)
        self.assertEqual(pub[0], 0x04)

    def test_point_is_on_curve(self):
        x, y = evm_crypto.point_mul(12345)
        self.assertTrue(evm_crypto.on_curve((x, y)))

    def test_scalarmul_matches_repeated_addition(self):
        g = evm_crypto.G
        acc = None
        for _ in range(7):
            acc = evm_crypto.point_add(acc, g)
        self.assertEqual(acc, evm_crypto.point_mul(7))


class TestCryptoAgainstIndependentImplementation(unittest.TestCase):
    """B. our code vs eth_keys -- two implementations, one answer."""

    def test_agrees_with_eth_keys(self):
        try:
            from eth_keys import keys
            from eth_utils import keccak
        except Exception as exc:                       # pragma: no cover
            self.skipTest("eth_keys unavailable: %r" % exc)

        for d in (1, 2, 3, 255, 65537, 2 ** 128 + 7,
                  0xDEADBEEFCAFEBABE0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF):
            pk = keys.PrivateKey(d.to_bytes(32, "big"))
            # public key, byte for byte.  eth_keys' to_bytes() is the bare
            # 64-byte x||y; ours is the 65-byte SEC1 form the contract asks
            # for, so the 0x04 prefix is prepended for the comparison.
            self.assertEqual(evm_crypto.pubkey_bytes(d),
                             b"\x04" + pk.public_key.to_bytes(),
                             "pubkey mismatch for d=%d" % d)
            # address: keccak over the 64 coordinate bytes, last 20 bytes
            body = pk.public_key.to_bytes()
            want = "0x" + keccak(body)[-20:].hex()
            got = evm_crypto.hex_address(
                evm_crypto.address_bytes_from_pubkey(b"\x04" + body))
            self.assertEqual(got, want, "address mismatch for d=%d" % d)


# ------------------------------------------------------------- C: the contract
class TestContract(unittest.TestCase):
    """C. every status code the contract promises, over real HTTP."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        os.environ["MASTER_KEYS_TOKEN"] = TOKEN
        import app as app_module
        cls.app_module = app_module
        # point the app at a throwaway directory
        cls.app_module.KEYS_DIR = Path(cls.tmp.name) / "master_keys"
        cls.app_module.store = app_module.KeyStore(cls.app_module.KEYS_DIR)
        from fastapi.testclient import TestClient
        cls.client = TestClient(cls.app_module.app)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()
        os.environ.pop("MASTER_KEYS_TOKEN", None)

    def _post(self, body, token=TOKEN):
        headers = {"Authorization": "Bearer %s" % token} if token else {}
        return self.client.post("/store", json=body, headers=headers)

    def test_01_valid_pair_is_201_and_writes_both_files(self):
        kp = _keypair(101)
        body = dict(kp, source="trustwallet_mt19937", note="acceptance")
        r = self._post(body)
        self.assertEqual(r.status_code, 201, r.text)
        self.assertEqual(r.json()["stored"], "new")

        root = self.app_module.KEYS_DIR
        jpath = root / ("%s.json" % kp["address"])
        tpath = root / ("%s.txt" % kp["address"])
        self.assertTrue(jpath.exists(), "json file missing")
        self.assertTrue(tpath.exists(), "txt file missing")

        # the .txt holds ONLY the private key, one line
        text = tpath.read_text(encoding="ascii")
        self.assertEqual(text, kp["privkey"] + "\n")
        self.assertEqual(len(text.strip().splitlines()), 1)

        # the .json holds the full record with an ISO timestamp
        data = json.loads(jpath.read_text(encoding="utf-8"))
        rec = data["records"][0]
        self.assertEqual(rec["address"], kp["address"])
        self.assertEqual(rec["pubkey"], kp["pubkey"])
        self.assertEqual(rec["privkey"], kp["privkey"])
        self.assertEqual(rec["source"], "trustwallet_mt19937")
        self.assertEqual(rec["note"], "acceptance")
        self.assertIn("T", rec["stored_at"])
        self.assertTrue(rec["stored_at"].endswith("Z"))

    def test_02_same_pair_again_is_duplicate_and_adds_no_file(self):
        kp = _keypair(102)
        body = dict(kp, source="trustwallet_mt19937")
        r1 = self._post(body)
        self.assertEqual(r1.status_code, 201, r1.text)

        root = self.app_module.KEYS_DIR
        before = sorted(p.name for p in root.iterdir())
        r2 = self._post(body)
        self.assertEqual(r2.status_code, 200, r2.text)
        self.assertEqual(r2.json()["stored"], "duplicate")
        after = sorted(p.name for p in root.iterdir())
        self.assertEqual(before, after, "duplicate wrote new files")

    def test_03_mismatched_address_is_422_and_writes_nothing(self):
        kp = _keypair(103)
        bad = dict(kp, source="trustwallet_mt19937")
        bad["address"] = "0x" + "11" * 20          # not the derived address
        root = self.app_module.KEYS_DIR
        before = sorted(p.name for p in root.iterdir())
        r = self._post(bad)
        self.assertEqual(r.status_code, 422, r.text)
        body = r.json()
        self.assertEqual(body["error"], "address_mismatch")
        self.assertIn("address", body)
        self.assertIn("derived_address", body)
        after = sorted(p.name for p in root.iterdir())
        self.assertEqual(before, after, "422 wrote files")

    def test_03b_mismatched_pubkey_is_422(self):
        kp = _keypair(104)
        bad = dict(kp, source="trustwallet_mt19937")
        bad["pubkey"] = "0x04" + "00" * 64
        r = self._post(bad)
        self.assertEqual(r.status_code, 422, r.text)
        self.assertEqual(r.json()["error"], "pubkey_mismatch")

    def test_03c_bad_shapes_are_422(self):
        kp = _keypair(105)
        for field, value in (("address", "0x123"),
                             ("privkey", "0xzz"),
                             ("pubkey", "0x0304" + "11" * 64)):
            bad = dict(kp, source="s")
            bad[field] = value
            r = self._post(bad)
            self.assertEqual(r.status_code, 422, "%s: %s" % (field, r.text))

    def test_04_conflict_keeps_both_keys(self):
        # a real address cannot have two different private keys -- that would
        # be a hash collision -- so the conflict path is exercised directly
        # against the store, which is where the rule lives.
        root = self.app_module.KEYS_DIR
        store = self.app_module.store
        kp = _keypair(106)
        rec = dict(kp, source="trustwallet_mt19937", note="first",
                   stored_at="2026-01-01T00:00:00Z")
        first = store.store(rec)
        self.assertEqual(first["stored"], "new")

        other = dict(rec, privkey="0x" + "%064x" % 107, note="second")
        second = store.store(other)
        self.assertEqual(second["stored"], "conflict")
        self.assertEqual(second["records"], 2)

        records = store.read_records(kp["address"])
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["privkey"], kp["privkey"])
        self.assertEqual(records[1]["privkey"], "0x" + "%064x" % 107)

        # both are in the one .json file
        data = json.loads((root / ("%s.json" % kp["address"]))
                          .read_text(encoding="utf-8"))
        self.assertEqual(len(data["records"]), 2)

        # and the .txt was NOT rewritten -- the first key still owns it
        txt = (root / ("%s.txt" % kp["address"])).read_text(encoding="ascii")
        self.assertEqual(txt, kp["privkey"] + "\n")

        # and index.csv has a row for each
        rows = store.read_index()
        self.assertGreaterEqual(len(rows), 2)

    def test_05_health_count_reflects_reality(self):
        r = self.client.get("/health")
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertTrue(body["ok"])
        real = len(list(self.app_module.KEYS_DIR.glob("*.json")))
        self.assertEqual(body["count"], real)

    def test_06_count_endpoint(self):
        r = self.client.get("/count")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["count"],
                         self.client.get("/health").json()["count"])

    def test_07_list_endpoint_lists_every_address(self):
        r = self.client.get("/list")
        self.assertEqual(r.status_code, 200)
        addresses = r.json()["addresses"]
        on_disk = sorted(p.stem for p in self.app_module.KEYS_DIR.glob("*.json"))
        self.assertEqual(sorted(addresses), on_disk)

    def test_08_root_has_contract_and_one_curl_example(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertIn("POST /store", body["endpoints"])
        self.assertIn("GET /health", body["endpoints"])
        self.assertIn("curl", body["example"])
        self.assertTrue(body["example"]["curl"].startswith("curl"))

    def test_09_list_needs_no_auth(self):
        r = self.client.get("/list")
        self.assertEqual(r.status_code, 200)

    def test_10_store_needs_a_token(self):
        kp = _keypair(108)
        body = dict(kp, source="s")
        r = self._post(body, token=None)
        self.assertEqual(r.status_code, 401)
        r = self._post(body, token="wrong-token")
        self.assertEqual(r.status_code, 401)


# ------------------------------------------------------------------ D: storage
class TestStorageRules(unittest.TestCase):
    """D. the append-only rules."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        from storage import KeyStore
        self.store = KeyStore(Path(self.tmp.name) / "master_keys")
        self.root = self.store.root

    def tearDown(self):
        self.tmp.cleanup()

    def _rec(self, d, **kw):
        kp = _keypair(d)
        rec = dict(kp, source="trustwallet_mt19937", note=None,
                   stored_at="2026-01-01T00:00:00Z")
        rec.update(kw)
        return rec

    def test_index_csv_header_and_rows(self):
        self.store.store(self._rec(201))
        rows = list(csv.reader(self.store.index_path.read_text(
            encoding="utf-8").splitlines()))
        self.assertEqual(rows[0], ["address", "source", "privkey", "stored_at"])
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1][1], "trustwallet_mt19937")

    def test_index_csv_is_never_rewritten(self):
        self.store.store(self._rec(202))
        first = self.store.index_path.read_text(encoding="utf-8")
        self.store.store(self._rec(203))
        second = self.store.index_path.read_text(encoding="utf-8")
        self.assertTrue(second.startswith(first),
                        "index.csv was rewritten instead of appended")
        self.assertEqual(len(second.splitlines()), len(first.splitlines()) + 1)

    def test_txt_is_never_rewritten(self):
        rec = self._rec(204)
        self.store.store(rec)
        txt = self.store.txt_path(rec["address"])
        original = txt.read_text(encoding="ascii")
        mtime = txt.stat().st_mtime_ns
        # a second, different key for the same address must not touch the txt
        self.store.store(dict(rec, privkey="0x" + "%064x" % 205))
        self.assertEqual(txt.read_text(encoding="ascii"), original)
        self.assertEqual(txt.stat().st_mtime_ns, mtime)

    def test_nothing_is_ever_deleted(self):
        rec = self._rec(206)
        self.store.store(rec)
        before = sorted(p.name for p in self.root.iterdir())
        self.store.store(dict(rec, privkey="0x" + "%064x" % 207))
        after = sorted(p.name for p in self.root.iterdir())
        self.assertEqual(before, after,
                         "a conflict created or removed files")

    def test_store_creates_the_folder(self):
        from storage import KeyStore
        target = Path(self.tmp.name) / "brand_new" / "master_keys"
        self.assertFalse(target.exists())
        KeyStore(target)
        self.assertTrue(target.is_dir())


# --------------------------------------------------------------------- E: auth
class TestAuth(unittest.TestCase):
    """E. the auth rules."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["MASTER_KEYS_TOKEN"] = TOKEN
        import app as app_module
        self.app_module = app_module
        app_module.KEYS_DIR = Path(self.tmp.name) / "master_keys"
        app_module.store = app_module.KeyStore(app_module.KEYS_DIR)
        from fastapi.testclient import TestClient
        self.client = TestClient(app_module.app)

    def tearDown(self):
        self.tmp.cleanup()
        os.environ.pop("MASTER_KEYS_TOKEN", None)
        os.environ.pop("TOKEN", None)

    def test_no_token_configured_refuses_writes(self):
        os.environ.pop("MASTER_KEYS_TOKEN", None)
        kp = _keypair(301)
        r = self.client.post("/store", json=dict(kp, source="s"),
                              headers={"Authorization": "Bearer whatever"})
        self.assertEqual(r.status_code, 503)
        # reads still work
        self.assertEqual(self.client.get("/health").status_code, 200)

    def test_token_env_var_fallback(self):
        os.environ.pop("MASTER_KEYS_TOKEN", None)
        os.environ["TOKEN"] = TOKEN
        kp = _keypair(302)
        r = self.client.post("/store", json=dict(kp, source="s"),
                              headers={"Authorization": "Bearer %s" % TOKEN})
        self.assertEqual(r.status_code, 201, r.text)

    def test_token_is_not_in_the_source(self):
        src = (HERE / "app.py").read_text(encoding="utf-8")
        self.assertNotIn(TOKEN, src)
        self.assertNotIn("sk-", src)


# ----------------------------------------------------------------------- F: no net
class TestNoNetwork(unittest.TestCase):
    """F. the negative guarantee: the service cannot reach a chain.

    Checked with the AST rather than by grepping the text, so the assertions
    are about what the code DOES rather than about which words appear in a
    docstring that happens to describe the absence.
    """

    #: modules that could open a connection to anything
    FORBIDDEN_MODULES = {"requests", "httpx", "aiohttp", "urllib",
                         "socket", "web3", "eth_tester", "jsonrpc",
                         "http", "websockets", "urllib3"}

    #: callables that are unambiguously an outbound or chain call
    FORBIDDEN_CALLS = {"urlopen", "urlretrieve", "create_connection",
                       "getaddrinfo", "eth_getbalance", "eth_call",
                       "eth_sendrawtransaction", "send_raw_transaction",
                       "send_transaction", "broadcasttransaction",
                       "broadcast_transaction", "sendrawtransaction"}

    def _tree(self, name):
        src = (HERE / name).read_text(encoding="utf-8")
        return ast.parse(src, filename=name)

    def _imported_roots(self, tree):
        roots = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    roots.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                if node.module and node.level == 0:
                    roots.add(node.module.split(".")[0])
        return roots

    def test_no_network_module_is_imported_anywhere(self):
        for name in ("app.py", "storage.py", "evm_crypto.py", "keccak.py"):
            roots = self._imported_roots(self._tree(name))
            bad = roots & self.FORBIDDEN_MODULES
            self.assertFalse(bad, "%s imports %s" % (name, sorted(bad)))

    def test_no_network_or_chain_call_is_made(self):
        for name in ("app.py", "storage.py", "evm_crypto.py", "keccak.py"):
            tree = self._tree(name)
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                if isinstance(func, ast.Attribute):
                    called = func.attr
                elif isinstance(func, ast.Name):
                    called = func.id
                else:
                    continue
                self.assertNotIn(
                    called.lower(), self.FORBIDDEN_CALLS,
                    "%s calls %s" % (name, called))

    def test_no_remote_url_in_the_code(self):
        """Any URL string that is not localhost would be a destination."""
        for name in ("app.py", "storage.py", "evm_crypto.py", "keccak.py"):
            tree = self._tree(name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    value = node.value
                    for scheme in ("http://", "https://", "wss://", "ws://"):
                        if scheme in value:
                            self.assertIn(
                                "127.0.0.1", value,
                                "%s holds a non-local URL: %s" % (name, value))

    def test_chain_word_only_appears_in_prose_that_denies_it(self):
        """The word may appear, but only in a sentence saying it does not."""
        tree = self._tree("app.py")
        # docstrings are ast.Constant too, so collect the function bodies
        # separately: any string literal in code (not a docstring) that names
        # a chain API would be a real smell.
        docstrings = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.FunctionDef,
                                 ast.AsyncFunctionDef, ast.ClassDef)):
                doc = ast.get_docstring(node, clean=False)
                if doc:
                    docstrings.add(doc)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if node.value in docstrings:
                    continue
                low = node.value.lower()
                for marker in ("eth_getbalance", "eth_call", "etherscan",
                               "infura", "alchemy", "web3provider"):
                    self.assertNotIn(marker, low,
                                     "app.py has a live marker: %s" % node.value)


# ------------------------------------------------------- G: the vault contract
class TestVault(unittest.TestCase):
    """G. the new contract: derive, login, board, and the raw storage."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        os.environ["MASTER_KEYS_TOKEN"] = TOKEN
        import app as app_module
        cls.app_module = app_module
        cls.app_module.KEYS_DIR = Path(cls.tmp.name) / "master_keys"
        cls.app_module.store = app_module.KeyStore(cls.app_module.KEYS_DIR)
        from fastapi.testclient import TestClient
        cls.client = TestClient(cls.app_module.app)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()
        os.environ.pop("MASTER_KEYS_TOKEN", None)

    def _post(self, body, token=TOKEN):
        headers = {"Authorization": "Bearer %s" % token} if token else {}
        return self.client.post("/store", json=body, headers=headers)

    def _login(self, username="1NESS", password="072316"):
        return self.client.post("/auth/login",
                                 json={"username": username,
                                       "password": password})

    # ----------------------------------------------------------- /derive
    def test_11_derive_returns_the_address_of_a_public_key(self):
        kp = _keypair(401)
        r = self.client.post("/derive", json={"pubkey": kp["pubkey"]})
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertEqual(body["address"], kp["address"])
        self.assertEqual(body["pubkey"], kp["pubkey"])

    def test_12_derive_needs_no_token(self):
        kp = _keypair(402)
        r = self.client.post("/derive", json={"pubkey": kp["pubkey"]})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["address"], kp["address"])

    def test_13_derive_rejects_a_bad_pubkey(self):
        r = self.client.post("/derive", json={"pubkey": "0x04zz"})
        self.assertEqual(r.status_code, 422)
        self.assertEqual(r.json()["detail"]["error"], "invalid_pubkey")

    # ------------------------------------------------------- /auth/login
    def test_14_login_with_the_right_credentials_returns_a_token(self):
        r = self._login()
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertTrue(body["token"])
        self.assertEqual(body["username"], "1NESS")
        self.assertGreater(body["expires_in"], 0)

    def test_15_login_with_the_wrong_password_is_401(self):
        r = self._login(password="wrong")
        self.assertEqual(r.status_code, 401)
        r = self._login(username="nobody")
        self.assertEqual(r.status_code, 401)

    def test_16_login_never_returns_the_password(self):
        r = self._login()
        self.assertNotIn("072316", r.text)
        self.assertNotIn("password", r.json())

    # ------------------------------------------------------------ /board
    def test_17_board_needs_a_session_or_the_token(self):
        r = self.client.get("/board")
        self.assertEqual(r.status_code, 401)
        r = self.client.get("/board",
                            headers={"Authorization": "Bearer nope"})
        self.assertEqual(r.status_code, 401)

    def test_18_board_opens_with_a_session_token(self):
        session = self._login().json()["token"]
        r = self.client.get("/board",
                            headers={"Authorization": "Bearer %s" % session})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertIn("records", r.json())
        self.assertIn("keys", r.json())
        self.assertIn("count", r.json())

    def test_19_board_opens_with_the_write_token(self):
        r = self.client.get("/board",
                            headers={"Authorization": "Bearer %s" % TOKEN})
        self.assertEqual(r.status_code, 200, r.text)

    def test_20_board_shows_the_key_pair_raw_with_balance_and_chain(self):
        kp = _keypair(403)
        body = dict(kp, source="trustwallet_mt19937", balance="1.25",
                    chain="ethereum", note="vault test")
        r = self._post(body)
        self.assertEqual(r.status_code, 201, r.text)

        session = self._login().json()["token"]
        r = self.client.get("/board",
                            headers={"Authorization": "Bearer %s" % session})
        self.assertEqual(r.status_code, 200)
        recs = [x for x in r.json()["records"]
                if x["address"] == kp["address"]]
        self.assertEqual(len(recs), 1)
        rec = recs[0]
        # RAW: the private key is shown exactly as it was stored
        self.assertEqual(rec["privkey"], kp["privkey"])
        self.assertEqual(rec["pubkey"], kp["pubkey"])
        # the caller's own balance and chain come back untouched
        self.assertEqual(rec["balance"], "1.25")
        self.assertEqual(rec["chain"], "ethereum")

    def test_20b_the_board_draws_one_entry_per_key_pair(self):
        """A revision appends a reading; the board shows the latest one."""
        kp = _keypair(411)
        first = dict(kp, source="trustwallet_mt19937", balance="1.0",
                     chain="ethereum")
        self.assertEqual(self._post(first).status_code, 201)
        self.assertEqual(self._post(dict(first, balance="2.0")).status_code,
                         200)

        session = self._login().json()["token"]
        r = self.client.get("/board",
                            headers={"Authorization": "Bearer %s" % session})
        self.assertEqual(r.status_code, 200)
        data = r.json()
        keys = [x for x in data["keys"] if x["address"] == kp["address"]]
        self.assertEqual(len(keys), 1, "one key pair, one card")
        self.assertEqual(keys[0]["balance"], "2.0", "the latest reading")
        self.assertEqual(keys[0]["readings"], 2)
        # the history is still there, in full
        self.assertEqual(len([x for x in data["records"]
                              if x["address"] == kp["address"]]), 2)

    # ---------------------------------------------- the storage outcomes
    def test_21_a_public_key_only_record_writes_no_txt(self):
        kp = _keypair(404)
        r = self._post({"pubkey": kp["pubkey"], "source": "pubkey_only",
                         "balance": "0", "chain": "base"})
        self.assertEqual(r.status_code, 201, r.text)
        self.assertEqual(r.json()["stored"], "new")

        root = self.app_module.KEYS_DIR
        self.assertTrue((root / ("%s.json" % kp["address"])).exists())
        self.assertFalse((root / ("%s.txt" % kp["address"])).exists(),
                         "a record with no private key must not write a .txt")

    def test_22_a_new_balance_is_a_revision_and_is_appended(self):
        kp = _keypair(405)
        first = dict(kp, source="trustwallet_mt19937", balance="1.0",
                     chain="ethereum")
        r = self._post(first)
        self.assertEqual(r.status_code, 201, r.text)
        self.assertEqual(r.json()["stored"], "new")

        second = dict(first, balance="2.0")
        r = self._post(second)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["stored"], "revision")

        recs = self.app_module.store.read_records(kp["address"])
        self.assertEqual(len(recs), 2)
        self.assertEqual([x["balance"] for x in recs], ["1.0", "2.0"])

    def test_23_the_same_reading_twice_is_a_duplicate(self):
        kp = _keypair(406)
        body = dict(kp, source="trustwallet_mt19937", balance="3.0",
                    chain="ethereum")
        self.assertEqual(self._post(body).json()["stored"], "new")
        r = self._post(body)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["stored"], "duplicate")

    def test_24_a_wrong_address_is_422_and_nothing_is_written(self):
        kp = _keypair(407)
        bad = dict(kp, source="s", address="0x" + "11" * 20)
        root = self.app_module.KEYS_DIR
        before = sorted(p.name for p in root.iterdir())
        r = self._post(bad)
        self.assertEqual(r.status_code, 422, r.text)
        self.assertEqual(r.json()["error"], "address_mismatch")
        after = sorted(p.name for p in root.iterdir())
        self.assertEqual(before, after, "422 wrote files")

    def test_25_a_privkey_that_does_not_match_the_pubkey_is_422(self):
        kp = _keypair(408)
        bad = dict(kp, source="s", privkey="0x" + "%064x" % 409)
        r = self._post(bad)
        self.assertEqual(r.status_code, 422, r.text)
        self.assertEqual(r.json()["error"], "pubkey_mismatch")

    # ---------------------------------------------------------- the page
    def test_26_the_cover_page_is_served(self):
        r = self.client.get("/ui/")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertIn("KEYVAULT", r.text)
        self.assertIn("/ui/app.js", r.text)

    def test_27_the_static_assets_are_served(self):
        for path in ("/ui/style.css", "/ui/app.js"):
            r = self.client.get(path)
            self.assertEqual(r.status_code, 200, path)
            self.assertTrue(r.text)

    def test_28_the_page_has_no_third_party_urls(self):
        """No CDN: the cover page must not reach out for anything."""
        for name in ("index.html", "style.css", "app.js"):
            src = (self.app_module.WEB_DIR / name).read_text(encoding="utf-8")
            for marker in ("http://", "https://", "//cdn", "cdnjs", "unpkg",
                           "jsdelivr", "googleapis"):
                self.assertNotIn(marker, src,
                                 "%s holds %s" % (name, marker))


if __name__ == "__main__":
    unittest.main(verbosity=2)
