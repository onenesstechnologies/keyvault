"""storage.py -- the filesystem store: master_keys/ beside the code.

Layout, exactly as specified:

    master_keys/<address>.json   full record, all fields, ISO timestamp
    master_keys/<address>.txt    ONLY the private key, one line, 0x + 64 hex
    master_keys/index.csv        address,source,privkey,stored_at

Rules that this module enforces, not merely documents:

  append-only   Nothing is ever deleted.  index.csv is opened in append mode
                and never rewritten.  A <address>.txt is written once, when
                the address is first seen, and is never rewritten afterwards.
  both kept     If a second, DIFFERENT private key arrives for an address
                that is already stored, that is a conflict -- not an
                overwrite.  Both records are kept: the second one is added to
                the address's .json (which holds a list of records) and gets
                its own line in index.csv.  The original .txt keeps the
                original key, because the .txt is the MetaMask paste target
                and rewriting it would destroy the first key.
  no database   Files only.  There is no sqlite, no redis, no ORM, and no
                network client anywhere in this package.

A note on what is deliberately absent: this module never asks a chain, a
node, or an explorer anything.  It verifies arithmetic and writes bytes.  The
only inputs are the bytes in the request body and the files on disk.
"""
from __future__ import annotations

import csv
import json
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# --------------------------------------------------------------------- shapes
ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
PRIVKEY_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
PUBKEY_RE = re.compile(r"^0x04[0-9a-fA-F]{128}$")

INDEX_HEADER = ["address", "source", "privkey", "stored_at"]

#: One lock for the whole store.  A single process is the deployment target,
#: but a thread pool inside uvicorn is still several threads, and two
#: concurrent stores for the same address must not both decide to write.
_LOCK = threading.Lock()


class StorageError(Exception):
    """Raised for a caller mistake.  Carries a machine-readable code."""

    def __init__(self, code: str, message: str, detail: dict | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.detail = detail or {}


def utc_now_iso() -> str:
    """Current UTC time as an ISO-8601 string with a Z suffix."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class KeyStore:
    """The master_keys/ folder, and the rules that govern it."""

    def __init__(self, root: Path | str):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ paths
    @property
    def index_path(self) -> Path:
        return self.root / "index.csv"

    def json_path(self, address: str) -> Path:
        return self.root / ("%s.json" % address.lower())

    def txt_path(self, address: str) -> Path:
        return self.root / ("%s.txt" % address.lower())

    # ------------------------------------------------------------------ reads
    def addresses(self) -> list[str]:
        """Every stored address, sorted.  Reads the .json files on disk."""
        out = []
        for path in self.root.glob("*.json"):
            name = path.stem
            if ADDRESS_RE.match(name):
                out.append(name.lower())
        return sorted(out)

    def count(self) -> int:
        """How many distinct addresses are stored."""
        return len(self.addresses())

    def read_records(self, address: str) -> list[dict]:
        """All records stored under one address (empty if there are none)."""
        path = self.json_path(address)
        if not path.exists():
            return []
        try:
            with path.open("r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            return []
        if isinstance(data, dict):
            recs = data.get("records")
            return list(recs) if isinstance(recs, list) else []
        if isinstance(data, list):
            return list(data)
        return []

    def read_index(self) -> list[dict]:
        """The index.csv rows, in file order."""
        if not self.index_path.exists():
            return []
        rows = []
        with self.index_path.open("r", encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                rows.append(row)
        return rows

    def read_all_records(self) -> list[dict]:
        """Every stored record, across every address.

        The whole history, in the order it was written: a revision adds a
        record rather than replacing one, so an address can appear more
        than once here.  Nothing is dropped.
        """
        out: list[dict] = []
        for address in self.addresses():
            for rec in self.read_records(address):
                item = dict(rec)
                item.setdefault("address", address)
                out.append(item)
        return out

    def read_latest_records(self) -> list[dict]:
        """One entry per key pair: the most recent reading of each address.

        This is what the board draws.  A revision appends a new reading, so
        the LATEST one carries the current balance and chain -- but the
        earlier readings are not thrown away: they stay on disk, and each
        entry says how many there are in "readings".
        """
        out: list[dict] = []
        for address in self.addresses():
            recs = self.read_records(address)
            if not recs:
                continue
            latest = dict(recs[-1])
            latest.setdefault("address", address)
            latest["readings"] = len(recs)
            out.append(latest)
        return out


    # ----------------------------------------------------------------- writes
    def _write_json(self, address: str, records: list[dict]) -> None:
        """Write the address's record file.

        The file holds {"address": ..., "records": [...]}.  The list is what
        lets a conflict keep BOTH keys in the one file the contract names.
        A conflict therefore does rewrite this .json -- that is the point of
        it -- but it never rewrites the .txt, and it never removes a record.
        """
        path = self.json_path(address)
        payload = {"address": address.lower(), "records": records}
        tmp = path.with_suffix(".json.tmp")
        with tmp.open("w", encoding="utf-8", newline="\n") as fh:
            json.dump(payload, fh, indent=2, sort_keys=False)
            fh.write("\n")
        os.replace(tmp, path)

    def _append_index(self, address: str, source: str, privkey: str,
                      stored_at: str) -> None:
        """Append one row to index.csv.  Open in append mode, never rewrite."""
        new_file = not self.index_path.exists()
        with self.index_path.open("a", encoding="utf-8", newline="") as fh:
            writer = csv.writer(fh, lineterminator="\n")
            if new_file:
                writer.writerow(INDEX_HEADER)
            writer.writerow([address.lower(), source, privkey, stored_at])

    def _write_txt(self, address: str, privkey: str | None) -> None:
        """Write <address>.txt: ONLY the private key, one line, 0x + 64 hex.

        Written exactly once per address.  If the file already exists it is
        left completely alone -- the first key that arrived for this address
        keeps the paste target, and the second key is preserved in the .json
        and in index.csv instead of destroying it.

        A record that carries no private key at all (a public key on its own)
        has nothing to paste into MetaMask, so no .txt is written for it.
        The .txt appears later if the private key ever turns up.
        """
        if not privkey:
            return
        path = self.txt_path(address)
        if path.exists():
            return
        # "x" is exclusive create: it fails if the file appeared in between,
        # which is exactly the guarantee we want.
        try:
            with path.open("x", encoding="ascii", newline="\n") as fh:
                fh.write(privkey + "\n")
        except FileExistsError:
            return

    def store(self, record: dict) -> dict:
        """Store one verified key pair, exactly as it was handed over.

        Returns a dict describing what happened:
            {"stored": "new" | "duplicate" | "revision" | "conflict", ...}

        The caller has already verified the pair; this method assumes the
        record's fields are consistent with each other.

        Four outcomes, and the difference between the last three is the
        whole point of keeping a LIST of records per address:

          new         first time this address is seen
          duplicate   the same key pair, the same balance and chain: nothing
                      is written, nothing is changed
          revision    the SAME key pair, but a different balance or chain:
                      the new reading is APPENDED, so the history of what the
                      balance was is preserved and the .txt is not rewritten
          conflict    a DIFFERENT key for a known address: both are kept
        """
        address = record["address"].lower()
        privkey = record.get("privkey") or ""
        source = record.get("source") or ""
        stored_at = record.get("stored_at") or utc_now_iso()

        with _LOCK:
            existing = self.read_records(address)

            if existing:
                for rec in existing:
                    if not self._same_pair(rec, record):
                        continue
                    if self._same_reading(rec, record):
                        return {"stored": "duplicate", "address": address,
                                "records": len(existing)}
                    # Same key, new balance or chain: append the new reading.
                    # Nothing is deleted and the .txt keeps its original key.
                    existing.append(record)
                    self._write_json(address, existing)
                    self._append_index(address, source, privkey, stored_at)
                    self._write_txt(address, privkey)
                    return {"stored": "revision", "address": address,
                            "records": len(existing)}
                # A different key for a known address: a conflict.  Keep BOTH.
                existing.append(record)
                self._write_json(address, existing)
                self._append_index(address, source, privkey, stored_at)
                self._write_txt(address, privkey)
                return {"stored": "conflict", "address": address,
                        "records": len(existing)}

            # First time this address is seen.
            self._write_json(address, [record])
            self._write_txt(address, privkey)
            self._append_index(address, source, privkey, stored_at)
            return {"stored": "new", "address": address, "records": 1}

    # ---------------------------------------------------------------- identity
    @staticmethod
    def _same_pair(a: dict, b: dict) -> bool:
        """True when two records describe the SAME key pair.

        Two records with private keys are compared by the private key.  When
        one of them carries no private key at all (a public key on its own)
        the public key decides, because the address is derived from it and
        two different private keys cannot share one address.
        """
        pa = (a.get("privkey") or "").strip().lower()
        pb = (b.get("privkey") or "").strip().lower()
        if pa and pb:
            return pa == pb
        return ((a.get("pubkey") or "").strip().lower()
                == (b.get("pubkey") or "").strip().lower())

    @staticmethod
    def _same_reading(a: dict, b: dict) -> bool:
        """True when two records also agree on balance, chain and key bytes.

        A record that carries a private key and one that does not are NOT
        the same reading: the second one adds information (the key itself),
        so it is appended rather than swallowed as a duplicate.
        """
        return ((a.get("privkey") or "") == (b.get("privkey") or "")
                and (a.get("balance") or "") == (b.get("balance") or "")
                and (a.get("chain") or "") == (b.get("chain") or ""))

    # ------------------------------------------------------------------ misc
    def summary(self) -> dict[str, Any]:
        """A short description of what is on disk, for the health endpoint."""
        addresses = self.addresses()
        records = sum(len(self.read_records(a)) for a in addresses)
        return {
            "count": len(addresses),
            "records": records,
            "index_rows": len(self.read_index()),
            "root": str(self.root),
        }
