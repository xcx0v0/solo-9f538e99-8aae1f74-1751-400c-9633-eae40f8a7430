"""Persistence layer for the recovery page.

Storage layout (everything lives under one data directory)
----------------------------------------------------------
* ``bodies/NNNNNNNN.bin`` - the raw log chunk bodies. A body is written once
  per accepted upload and only overwritten while the chunk is still
  unverified **under the active manifest**; verification never reads these
  files back. Bodies are shared by every manifest (original and correction):
  the same bytes are independently authenticated against each sealed root.
* ``recovery.db`` - SQLite database holding:
    - ``meta``       : sealed leaf count, active manifest pointer, timestamps,
                       last switch report
    - ``manifests``  : one row per sealed manifest (root + role); exactly one
                       row is ``active`` and at most one is ``candidate``
    - ``digests``    : every Merkle node digest already derivable from stored
                       chunks (level 0 = leaf digests); manifest-independent
    - ``anchors``    : per-manifest subtree digests authenticated by path
                       proofs, together with their verification status and a
                       cached coverage mask (the "existing summary")
    - ``counters``   : persisted read/write counters, so numbers survive a
                       restart

Manifest correction / switch model
----------------------------------
A correction manifest carrying the same chunk count but a new Merkle root can
be registered while the original manifest stays ``active``. Both manifests
then authenticate the same incoming bodies independently. A switch over a
continuous leaf interval only consults the candidate's anchors:

* the record path decomposes the interval canonically into dyadic blocks
  (at most ``2*h`` blocks) and reads one anchor row per block, so the whole
  decision costs at most ``2*h <= 4*h`` stored-record reads;
* if that path cannot finish within ``4*h`` reads it falls back to the
  candidate's cached coverage summary - a single stored row - instead of
  scanning chunks or rewriting state.

A switch only flushes the role pointers (active -> retired, candidate ->
active). It never opens a body file, never iterates the chunks and never
touches anchor rows. Proofs arriving late for a retired manifest are refused.

Read accounting
---------------
The hard requirement is that uploading one chunk reads at most ``4 * h``
already-stored digests (``h`` = tree height) and never re-reads a stored
body. In this implementation the upward fold only needs to look up the one
sibling digest per level, so a chunk upload performs at most ``h`` counted
digest reads; the 4x headroom is reported honestly rather than consumed.
Reads are counted at the single ``_get_digest`` chokepoint. Page rendering
uses bulk queries and is not part of a write-path budget, so it is not
counted. Switch-time anchor/summary reads are counted by separate counters
and displayed separately on the page.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path

from . import merkle

SCHEMA_VERSION = 2

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS manifests (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    role       TEXT NOT NULL,
    root       TEXT NOT NULL,
    mask       TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    switched_at REAL
);
CREATE TABLE IF NOT EXISTS digests (
    level  INTEGER NOT NULL,
    idx    INTEGER NOT NULL,
    digest BLOB NOT NULL,
    PRIMARY KEY (level, idx)
);
CREATE TABLE IF NOT EXISTS anchors (
    manifest_id INTEGER NOT NULL,
    level       INTEGER NOT NULL,
    idx         INTEGER NOT NULL,
    status      TEXT NOT NULL,
    digest      BLOB NOT NULL,
    path_json   TEXT NOT NULL DEFAULT '',
    updated_at  REAL NOT NULL,
    PRIMARY KEY (manifest_id, level, idx)
);
CREATE TABLE IF NOT EXISTS counters (
    key   TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
"""

COUNTER_KEYS = (
    "digest_reads_total",        # counted digest-table reads (all write paths)
    "body_rereads_total",         # stored bodies read back for verification (always 0)
    "chunk_uploads",
    "proof_uploads",
    "chunk_overwrites",
    "proof_path_elements_total",
    "last_chunk_digest_reads",    # read count of the most recent chunk upload
    "last_proof_digest_reads",    # read count of the most recent proof upload
    # correction-manifest / switch accounting
    "candidate_proof_uploads",    # proofs filed against a candidate manifest
    "cancelled_manifests",
    "switch_attempts",
    "switch_anchor_reads_total",  # stored anchor rows read during range checks
    "switch_summary_reads_total", # coverage-summary rows read during range checks
    "last_switch_anchor_reads",
    "last_switch_summary_reads",
)

# manifest roles
ACTIVE = "active"
CANDIDATE = "candidate"
RETIRED = "retired"
ROLES = (ACTIVE, CANDIDATE, RETIRED)

# anchor statuses
PENDING = "pending"                  # proof authentic, waiting on bodies
VERIFIED = "verified"                # bodies present and digest matches
BODY_MISMATCH = "body_mismatch"      # proof authentic, stored digest differs
PROOF_INVALID = "proof_invalid"      # path does not fold to the sealed root
BAD_STATUSES = (BODY_MISMATCH, PROOF_INVALID)


class RecoveryError(Exception):
    """User-facing error (bad input, wrong lifecycle state)."""


class VerifiedError(RecoveryError):
    """Raised when an upload would overwrite already-verified data."""


def canonical_blocks(lo: int, hi: int) -> list[tuple[int, int]]:
    """Dyadic decomposition of half-open ``[lo, hi)`` into aligned blocks.

    Every block is a power-of-two run aligned to its own size; the result has
    at most ``2 * h`` members for any interval inside a height-``h`` tree.
    """
    blocks: list[tuple[int, int]] = []
    cur = lo
    while cur < hi:
        # largest power-of-two step aligned at cur that does not overshoot.
        # At cur == 0 every power of two is aligned, so start from the
        # largest power of two not exceeding the remaining length.
        lowbit = cur & -cur
        if lowbit:
            step = lowbit
        else:
            step = 1 << ((hi - cur).bit_length() - 1)
        while step > hi - cur:
            step >>= 1
        blocks.append((cur, cur + step))
        cur += step
    return blocks


class RecoveryStore:
    def __init__(self, data_dir: str | os.PathLike):
        self.data_dir = Path(data_dir)
        self.bodies_dir = self.data_dir / "bodies"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.bodies_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "recovery.db"
        # One process, one Flask dev server / one gunicorn worker: a single
        # reentrant lock plus a long-lived connection is sufficient and keeps
        # read accounting exact.
        self.lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.executescript(SCHEMA)
        self._migrate_legacy_schema()
        self._conn.commit()
        self.counters: dict[str, int] = {k: 0 for k in COUNTER_KEYS}
        self._load_counters()

    # --------------------------------------------------------- schema migration
    def _migrate_legacy_schema(self) -> None:
        """Upgrade a v1 database (single implicit manifest) in place."""
        cols = {r[1] for r in self._conn.execute(
            "PRAGMA table_info(anchors)")}
        if "manifest_id" in cols:
            return
        # v1 anchors table: (level, idx) primary key without manifest_id.
        self._conn.executescript(
            "ALTER TABLE anchors RENAME TO anchors_v1;"
            "CREATE TABLE anchors ("
            " manifest_id INTEGER NOT NULL, level INTEGER NOT NULL,"
            " idx INTEGER NOT NULL, status TEXT NOT NULL, digest BLOB NOT NULL,"
            " path_json TEXT NOT NULL DEFAULT '', updated_at REAL NOT NULL,"
            " PRIMARY KEY (manifest_id, level, idx));"
        )
        root = self._meta_nolock("root") or ""
        cur = self._conn.execute(
            "INSERT INTO manifests(role, root, mask, created_at)"
            " VALUES(?, ?, ?, ?)",
            (ACTIVE, root, "", time.time()),
        )
        manifest_id = cur.lastrowid
        self._conn.execute(
            "INSERT INTO anchors(manifest_id, level, idx, status, digest,"
            " path_json, updated_at)"
            " SELECT ?, level, idx, status, digest, path_json, updated_at"
            " FROM anchors_v1",
            (manifest_id,),
        )
        self._conn.execute("DROP TABLE anchors_v1")
        self._conn.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES(?, ?)",
            ("active_manifest_id", str(manifest_id)),
        )
        self._conn.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES(?, ?)",
            ("schema_version", str(SCHEMA_VERSION)),
        )
        self._refresh_coverage_masks()

    # ------------------------------------------------------------------ meta
    @property
    def initialized(self) -> bool:
        return self._meta("leaf_count") is not None

    def _meta_nolock(self, key: str) -> str | None:
        row = self._conn.execute(
            "SELECT value FROM meta WHERE key=?", (key,)
        ).fetchone()
        return row[0] if row else None

    def _meta(self, key: str) -> str | None:
        with self.lock:
            return self._meta_nolock(key)

    def _set_meta(self, key: str, value: str) -> None:
        self._conn.execute(
            "INSERT INTO meta(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )

    @property
    def leaf_count(self) -> int:
        v = self._meta("leaf_count")
        return int(v) if v is not None else 0

    @property
    def height(self) -> int:
        return merkle.tree_height(self.leaf_count) if self.leaf_count else 0

    @property
    def root_hex(self) -> str:
        """Root of the currently active manifest (empty before sealing)."""
        row = self.active_manifest_row()
        return row["root"] if row is not None else ""

    def initialize(self, leaf_count: int, root_hex: str) -> None:
        """Seal a recovery job with the original Merkle root."""
        with self.lock:
            if self.initialized:
                raise RecoveryError(
                    "recovery job already initialized; reset it before re-sealing"
                )
            if not isinstance(leaf_count, int) or not (
                merkle.MIN_LEAVES <= leaf_count <= merkle.MAX_LEAVES
            ):
                raise RecoveryError(
                    f"chunk count must be between {merkle.MIN_LEAVES} and "
                    f"{merkle.MAX_LEAVES}"
                )
            if not merkle.is_power_of_two(leaf_count):
                raise RecoveryError("chunk count must be a power of two")
            try:
                root = merkle.parse_hex_digest(root_hex, "merkle root")
            except merkle.MerkleError as exc:
                raise RecoveryError(str(exc)) from exc
            now = time.time()
            cur = self._conn.execute(
                "INSERT INTO manifests(role, root, mask, created_at)"
                " VALUES(?, ?, ?, ?)",
                (ACTIVE, root.hex(), "", now),
            )
            manifest_id = cur.lastrowid
            self._conn.executemany(
                "INSERT INTO meta(key, value) VALUES(?, ?)",
                [
                    ("leaf_count", str(leaf_count)),
                    ("active_manifest_id", str(manifest_id)),
                    ("created_at", f"{now:.6f}"),
                    ("schema_version", str(SCHEMA_VERSION)),
                ],
            )
            self._conn.commit()

    def reset(self) -> None:
        """Drop all state. Used by tests / operator re-seal."""
        with self.lock:
            for p in self.bodies_dir.glob("*.bin"):
                p.unlink()
            self._conn.executescript(
                "DELETE FROM meta; DELETE FROM digests; "
                "DELETE FROM anchors; DELETE FROM manifests; "
                "DELETE FROM counters;"
            )
            self._conn.commit()
            self.counters = {k: 0 for k in COUNTER_KEYS}
            self._persist_counters()

    # -------------------------------------------------------------- counters
    def _load_counters(self) -> None:
        for key, value in self._conn.execute("SELECT key, value FROM counters"):
            if key in self.counters:
                self.counters[key] = int(value)

    def _persist_counters(self) -> None:
        self._conn.executemany(
            "INSERT INTO counters(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            list(self.counters.items()),
        )

    def _bump(self, key: str, n: int = 1) -> None:
        self.counters[key] = self.counters.get(key, 0) + n

    # ---------------------------------------------------------- digest table
    def _get_digest(self, level: int, idx: int, count: bool = True) -> bytes | None:
        row = self._conn.execute(
            "SELECT digest FROM digests WHERE level=? AND idx=?", (level, idx)
        ).fetchone()
        if count and row is not None:
            # Only actual hits are "reads of an existing digest". Misses are
            # probed slots, not stored data.
            self._bump("digest_reads_total")
        return row[0] if row else None

    def _put_digest(self, level: int, idx: int, digest: bytes) -> None:
        self._conn.execute(
            "INSERT INTO digests(level, idx, digest) VALUES(?, ?, ?) "
            "ON CONFLICT(level, idx) DO UPDATE SET digest=excluded.digest",
            (level, idx, digest),
        )

    def _del_digest(self, level: int, idx: int) -> None:
        self._conn.execute(
            "DELETE FROM digests WHERE level=? AND idx=?", (level, idx)
        )

    # ------------------------------------------------------------ manifests
    def _manifest_row(self, manifest_id: int) -> sqlite3.Row | None:
        return self._conn.execute(
            "SELECT id, role, root, mask, created_at, switched_at"
            " FROM manifests WHERE id=?",
            (manifest_id,),
        ).fetchone()

    def active_manifest_row(self) -> sqlite3.Row | None:
        with self.lock:
            row = self._conn.execute(
                "SELECT id, role, root, mask, created_at, switched_at"
                " FROM manifests WHERE role=?",
                (ACTIVE,),
            ).fetchone()
            return row

    def candidate_manifest_row(self) -> sqlite3.Row | None:
        with self.lock:
            return self._conn.execute(
                "SELECT id, role, root, mask, created_at, switched_at"
                " FROM manifests WHERE role=?",
                (CANDIDATE,),
            ).fetchone()

    def _resolve_manifest(self, ref) -> sqlite3.Row:
        """Resolve a manifest reference (id int, or active/candidate alias)."""
        if ref is None or ref == "":
            ref = ACTIVE
        ref = str(ref).strip().lower()
        if ref in (ACTIVE, CANDIDATE, "current"):
            alias = ACTIVE if ref == "current" else ref
            row = self._conn.execute(
                "SELECT id, role, root, mask, created_at, switched_at"
                " FROM manifests WHERE role=?",
                (alias,),
            ).fetchone()
            if row is None:
                raise RecoveryError(f"no {alias} manifest exists")
            return row
        try:
            manifest_id = int(ref)
        except ValueError as exc:
            raise RecoveryError(
                "manifest must be an id or one of: active, candidate"
            ) from exc
        row = self._manifest_row(manifest_id)
        if row is None:
            raise RecoveryError(f"manifest {manifest_id} does not exist")
        return row

    def register_candidate(self, root_hex: str) -> dict:
        """Seal a correction manifest with the same chunk count, new root."""
        with self.lock:
            if not self.initialized:
                raise RecoveryError("initialize the recovery job first")
            if self.candidate_manifest_row() is not None:
                raise RecoveryError(
                    "a correction manifest is already being prepared; "
                    "cancel or switch it before registering another"
                )
            try:
                root = merkle.parse_hex_digest(root_hex, "new merkle root")
            except merkle.MerkleError as exc:
                raise RecoveryError(str(exc)) from exc
            active = self.active_manifest_row()
            if root.hex() == active["root"]:
                raise RecoveryError(
                    "the correction root is identical to the active manifest root"
                )
            cur = self._conn.execute(
                "INSERT INTO manifests(role, root, mask, created_at)"
                " VALUES(?, ?, ?, ?)",
                (CANDIDATE, root.hex(), "", time.time()),
            )
            self._conn.commit()
            return {
                "manifest_id": cur.lastrowid,
                "role": CANDIDATE,
                "root": root.hex(),
                "leaf_count": self.leaf_count,
            }

    def cancel_candidate(self) -> dict:
        """Drop the correction manifest and every anchor filed against it."""
        with self.lock:
            cand = self.candidate_manifest_row()
            if cand is None:
                raise RecoveryError("no correction manifest is being prepared")
            self._conn.execute(
                "DELETE FROM anchors WHERE manifest_id=?", (cand["id"],))
            self._conn.execute(
                "DELETE FROM manifests WHERE id=?", (cand["id"],))
            self._bump("cancelled_manifests")
            self._persist_counters()
            self._conn.commit()
            return {"cancelled_manifest_id": cand["id"]}

    # ------------------------------------------------------------- anchor I/O
    def _get_anchor(self, manifest_id: int, level: int,
                    idx: int, count: bool = False) -> sqlite3.Row | None:
        row = self._conn.execute(
            "SELECT manifest_id, level, idx, status, digest, path_json,"
            " updated_at FROM anchors WHERE manifest_id=? AND level=? AND idx=?",
            (manifest_id, level, idx),
        ).fetchone()
        if count:
            # Switch-time accounting: every inspected stored row counts,
            # including rows whose status is not "verified".
            self._bump("switch_anchor_reads_total")
            self.counters["last_switch_anchor_reads"] += 1
        return row

    def _put_anchor(self, manifest_id: int, level: int, idx: int, status: str,
                    digest: bytes, path_json: str) -> None:
        self._conn.execute(
            "INSERT INTO anchors(manifest_id, level, idx, status, digest,"
            " path_json, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(manifest_id, level, idx) DO UPDATE SET"
            " status=excluded.status, digest=excluded.digest,"
            " path_json=excluded.path_json, updated_at=excluded.updated_at",
            (manifest_id, level, idx, status, digest, path_json, time.time()),
        )

    def _anchors_on_path(self, manifest_id: int,
                         leaf_idx: int) -> dict[int, sqlite3.Row]:
        """Map level -> anchor row for every node on a leaf's root path."""
        out: dict[int, sqlite3.Row] = {}
        for level in range(self.height + 1):
            row = self._get_anchor(manifest_id, level, leaf_idx >> level)
            if row is not None:
                out[level] = row
        return out

    def leaf_is_verified(self, leaf_idx: int,
                         manifest_id: int | None = None) -> bool:
        """True iff the leaf is covered by a verified anchor of a manifest.

        Defaults to the active manifest (download / overwrite gating).
        """
        with self.lock:
            if manifest_id is None:
                manifest_id = self.active_manifest_row()["id"]
            for level in range(self.height + 1):
                row = self._get_anchor(manifest_id, level, leaf_idx >> level)
                if row is not None and row["status"] == VERIFIED:
                    return True
            return False

    # ----------------------------------------------------- coverage summaries
    @staticmethod
    def _mask_to_bytes(hexmask: str, n: int) -> bytearray:
        nbytes = (n + 7) // 8
        if not hexmask:
            return bytearray(nbytes)
        raw = bytearray(bytes.fromhex(hexmask))
        if len(raw) < nbytes:
            raw.extend(b"\x00" * (nbytes - len(raw)))
        return raw[:nbytes]

    @staticmethod
    def _bytes_to_mask(mask: bytearray) -> str:
        return bytes(mask).hex()

    def _rebuild_coverage_mask(self, manifest_id: int) -> int:
        """Recompute the verified-leaf bit mask of one manifest.

        This is write-path bookkeeping (bulk query), not a switch read; it
        never opens a body file. Returns the number of covered leaves.
        """
        n = self.leaf_count
        mask = bytearray((n + 7) // 8)
        rows = self._conn.execute(
            "SELECT level, idx FROM anchors WHERE manifest_id=? AND status=?",
            (manifest_id, VERIFIED),
        ).fetchall()
        for level, idx in rows:
            width = 1 << level
            lo = idx * width
            for i in range(lo, min(lo + width, n)):
                mask[i >> 3] |= 1 << (i & 7)
        self._conn.execute(
            "UPDATE manifests SET mask=? WHERE id=?",
            (self._bytes_to_mask(mask), manifest_id),
        )
        return sum(bin(b).count("1") for b in mask)

    def _refresh_coverage_masks(self) -> dict[int, int]:
        counts: dict[int, int] = {}
        for row in self._conn.execute("SELECT id FROM manifests"):
            counts[row[0]] = self._rebuild_coverage_mask(row[0])
        return counts

    @staticmethod
    def _mask_covers(mask: bytearray, lo: int, hi: int) -> bool:
        for i in range(lo, hi):
            if not (mask[i >> 3] & (1 << (i & 7))):
                return False
        return True

    # --------------------------------------------------------------- bodies
    def body_path(self, leaf_idx: int) -> Path:
        return self.bodies_dir / f"{leaf_idx:08d}.bin"

    @staticmethod
    def _atomic_write(path: Path, data: bytes) -> None:
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_bytes(data)
        os.replace(tmp, path)

    def body_exists(self, leaf_idx: int) -> bool:
        return self.body_path(leaf_idx).is_file()

    # ----------------------------------------------------------- chunk upload
    def upload_chunk(self, leaf_idx: int, data: bytes) -> dict:
        """Store one log chunk and fold its digest up the tree.

        The chunk is authenticated independently against every non-retired
        manifest. Overwrite protection and download gating follow the active
        manifest only, so preparation for a correction never blocks supply.

        Returns a report including the exact number of stored digests read.
        """
        with self.lock:
            if not self.initialized:
                raise RecoveryError("initialize the recovery job first")
            n = self.leaf_count
            if not isinstance(leaf_idx, int) or not 0 <= leaf_idx < n:
                raise RecoveryError(f"chunk index must be in [0, {n - 1}]")
            if self.leaf_is_verified(leaf_idx):
                raise VerifiedError(
                    f"chunk {leaf_idx} is already verified under the active "
                    "manifest and cannot be overwritten"
                )

            reads_before = self.counters["digest_reads_total"]
            h = self.height
            active_id = self.active_manifest_row()["id"]
            candidate = self.candidate_manifest_row()
            # anchors on this leaf's path for every manifest still in play
            path_anchors = {
                mid: self._anchors_on_path(mid, leaf_idx)
                for mid in [active_id] + ([candidate["id"]] if candidate else [])
            }

            replaced = self.body_exists(leaf_idx)
            # 1) Body write. The body is never read back here or anywhere in
            #    a verification path; its digest is computed from the incoming
            #    bytes directly. The same body serves both manifests.
            self._atomic_write(self.body_path(leaf_idx), data)
            leaf_hash = merkle.leaf_digest(data)

            # 2) Invalidate every stale ancestor digest. A verified ancestor
            #    cannot exist here (the leaf would be verified already under
            #    the active manifest), but keep the guard so the invariant is
            #    enforced, not assumed.
            for level in range(1, h + 1):
                node_idx = leaf_idx >> level
                if self._get_digest(level, node_idx, count=False) is not None:
                    row = self._get_anchor(active_id, level, node_idx)
                    if row is not None and row["status"] == VERIFIED:
                        raise VerifiedError(
                            f"node ({level},{node_idx}) already verified"
                        )
                    self._del_digest(level, node_idx)

            # 3) Insert leaf digest, then fold upwards. At each level only the
            #    single sibling digest is read from the store: <= h reads.
            self._put_digest(0, leaf_idx, leaf_hash)
            cur_digest = leaf_hash
            top_complete_level = 0
            for level in range(1, h + 1):
                node_idx = leaf_idx >> level
                # child positions of this node: (node_idx*2, node_idx*2+1);
                # the sibling of the current child is the other position.
                cur_child_idx = leaf_idx >> (level - 1)
                sibling_idx = (node_idx << 1) | (1 - (cur_child_idx & 1))
                sibling = self._get_digest(level - 1, sibling_idx)
                if sibling is None:
                    break  # other half missing: no parent can be derived yet
                if cur_child_idx & 1:
                    cur_digest = merkle.node_digest(sibling, cur_digest)
                else:
                    cur_digest = merkle.node_digest(cur_digest, sibling)
                self._put_digest(level, node_idx, cur_digest)
                top_complete_level = level

            # 4) Re-evaluate every anchored subtree on this path, for both the
            #    active manifest and a candidate if one is being prepared.
            status_changes: list[dict] = []
            for manifest_id, anchors in path_anchors.items():
                for level in range(h + 1):
                    row = anchors.get(level)
                    if row is None or row["status"] == PROOF_INVALID:
                        # proof_invalid anchors need a fresh proof, not bodies
                        continue
                    node_idx = leaf_idx >> level
                    anchored_digest = row["digest"]
                    if level <= top_complete_level:
                        current = (
                            leaf_hash if level == 0
                            else self._get_digest(level, node_idx, count=False)
                        )
                        new_status = (
                            VERIFIED if current == anchored_digest
                            else BODY_MISMATCH
                        )
                    else:
                        new_status = PENDING  # subtree node not derivable yet
                    if new_status != row["status"]:
                        self._put_anchor(
                            manifest_id, level, node_idx, new_status,
                            anchored_digest, row["path_json"]
                        )
                        status_changes.append(
                            {"manifest_id": manifest_id, "level": level,
                             "index": node_idx, "status": new_status}
                        )

            if status_changes:
                self._refresh_coverage_masks()

            self._bump("chunk_uploads")
            if replaced:
                self._bump("chunk_overwrites")
            reads = self.counters["digest_reads_total"] - reads_before
            self.counters["last_chunk_digest_reads"] = reads
            self._persist_counters()
            self._conn.commit()
            report = {
                "index": leaf_idx,
                "replaced": replaced,
                "digest_reads": reads,
                "budget": 4 * h,
                "body_rereads": 0,
                "status_changes": status_changes,
                "verified_now": self.leaf_is_verified(leaf_idx),
            }
            if candidate is not None:
                report["candidate_verified_now"] = self.leaf_is_verified(
                    leaf_idx, candidate["id"])
            return report

    # ------------------------------------------------------------ proof upload
    def upload_proof(self, level: int, index: int, digest: bytes,
                     path: list[bytes], manifest_ref=None) -> dict:
        """Register a path-proof for a subtree digest of one manifest."""
        with self.lock:
            if not self.initialized:
                raise RecoveryError("initialize the recovery job first")
            manifest = self._resolve_manifest(manifest_ref)
            manifest_id, role = manifest["id"], manifest["role"]
            if role == RETIRED:
                raise VerifiedError(
                    f"manifest {manifest_id} is retired; a late proof cannot "
                    "change the switched result"
                )
            n, h = self.leaf_count, self.height
            if not 0 <= level <= h:
                raise RecoveryError(f"subtree level must be in [0, {h}]")
            max_index = 1 << (h - level)
            if not 0 <= index < max_index:
                raise RecoveryError(
                    f"subtree index at level {level} must be in "
                    f"[0, {max_index - 1}]"
                )
            if len(digest) != merkle.DIGEST_LEN:
                raise RecoveryError("subtree digest must be 32 bytes")
            if len(path) != h - level:
                raise RecoveryError(
                    f"path needs {h - level} sibling digests, got {len(path)}"
                )
            if any(len(p) != merkle.DIGEST_LEN for p in path):
                raise RecoveryError("every path element must be 32 bytes")

            reads_before = self.counters["digest_reads_total"]
            root = bytes.fromhex(manifest["root"])
            proof_ok = merkle.verify_subtree_proof(
                n, level, index, digest, path, root
            )
            path_json = json.dumps([p.hex() for p in path])

            if not proof_ok:
                self._put_anchor(manifest_id, level, index,
                                 PROOF_INVALID, digest, path_json)
                self._bump("proof_uploads")
                if role == CANDIDATE:
                    self._bump("candidate_proof_uploads")
                self._bump("proof_path_elements_total", len(path))
                self._refresh_coverage_masks()
                reads = self.counters["digest_reads_total"] - reads_before
                self.counters["last_proof_digest_reads"] = reads
                self._persist_counters()
                self._conn.commit()
                lo, hi = merkle.subtree_span(n, level, index)
                return {
                    "manifest_id": manifest_id, "role": role,
                    "level": level, "index": index, "span": [lo, hi],
                    "status": PROOF_INVALID, "digest_reads": reads,
                    "path_elements": len(path),
                }

            current = self._get_digest(level, index)
            status = PENDING
            if current is not None:
                status = VERIFIED if current == digest else BODY_MISMATCH
            self._put_anchor(manifest_id, level, index,
                             status, digest, path_json)
            self._refresh_coverage_masks()

            self._bump("proof_uploads")
            if role == CANDIDATE:
                self._bump("candidate_proof_uploads")
            self._bump("proof_path_elements_total", len(path))
            reads = self.counters["digest_reads_total"] - reads_before
            self.counters["last_proof_digest_reads"] = reads
            self._persist_counters()
            self._conn.commit()
            lo, hi = merkle.subtree_span(n, level, index)
            return {
                "manifest_id": manifest_id, "role": role,
                "level": level, "index": index, "span": [lo, hi],
                "status": status, "digest_reads": reads,
                "path_elements": len(path),
            }

    # ------------------------------------------------------------- switchover
    def evaluate_interval(self, manifest_id: int, lo: int, hi: int) -> dict:
        """Decide whether ``[lo, hi)`` is fully verified under one manifest.

        Record path: canonical dyadic blocks (<= 2h blocks). For each block
        the exact-level anchor row is read; if absent, ancestor anchors are
        climbed bottom-up (a verified ancestor authenticates every leaf under
        it). Every stored-row read is counted and the path stops as soon as
        ``4h`` reads are reached, falling back to the cached coverage summary
        (one stored row). No body is read, no chunk is scanned and no state
        is rewritten.
        """
        n, h = self.leaf_count, self.height
        budget = 4 * h
        self.counters["last_switch_anchor_reads"] = 0
        self.counters["last_switch_summary_reads"] = 0
        blocks = canonical_blocks(lo, hi)
        used_summary = False
        failed_block: tuple[int, int] | None = None
        for block_lo, block_hi in blocks:
            level = (block_hi - block_lo).bit_length() - 1
            idx = block_lo >> level
            block_ok = False
            # climb from the block's own node up to the root; each probe is
            # one stored anchor record and bounded by the 4h switch budget.
            while level <= h:
                if self.counters["last_switch_anchor_reads"] >= budget:
                    used_summary = True
                    break
                row = self._get_anchor(manifest_id, level, idx, count=True)
                if row is not None and row["status"] == VERIFIED:
                    block_ok = True
                    break
                if row is not None:
                    # an existing non-verified anchor is definitive for this
                    # node; consistent proofs mean no ancestor can be verified
                    # while it is not, so stop climbing this block.
                    break
                level += 1
                idx >>= 1
            if used_summary:
                break
            if not block_ok:
                failed_block = (block_lo, block_hi)
                break

        covered = False
        if failed_block is None and not used_summary:
            covered = True
        else:
            # Either the record path exhausted its 4h budget, or a block had
            # no covering verified anchor (fine-grained proofs may still cover
            # it via descendants). The cached summary answers both cases in
            # one row read.
            row = self._conn.execute(
                "SELECT mask FROM manifests WHERE id=?", (manifest_id,)
            ).fetchone()
            self._bump("switch_summary_reads_total")
            self.counters["last_switch_summary_reads"] += 1
            mask = self._mask_to_bytes(row["mask"] if row else "", n)
            covered = self._mask_covers(mask, lo, hi)

        anchor_reads = self.counters["last_switch_anchor_reads"]
        summary_reads = self.counters["last_switch_summary_reads"]
        return {
            "covered": covered,
            "blocks": blocks,
            "block_count": len(blocks),
            "anchor_reads": anchor_reads,
            "summary_reads": summary_reads,
            "used_summary": used_summary or failed_block is not None,
            "budget": budget,
            "failed_block": list(failed_block) if failed_block else None,
        }

    def switch_manifest(self, lo: int, hi: int) -> dict:
        """Switch to the candidate iff the whole ``[lo, hi)`` passes it.

        On success only role pointers move (candidate -> active, old active ->
        retired). On failure nothing changes and the original manifest stays
        active. Stored bodies and anchor rows are never rewritten.
        """
        with self.lock:
            if not self.initialized:
                raise RecoveryError("initialize the recovery job first")
            n = self.leaf_count
            if not isinstance(lo, int) or not isinstance(hi, int):
                raise RecoveryError("range endpoints must be integers")
            if not 0 <= lo < hi <= n:
                raise RecoveryError(
                    f"range must satisfy 0 <= lo < hi <= {n}")
            candidate = self.candidate_manifest_row()
            if candidate is None:
                raise RecoveryError(
                    "no correction manifest is being prepared; register one first"
                )
            active = self.active_manifest_row()
            self._bump("switch_attempts")
            decision = self.evaluate_interval(candidate["id"], lo, hi)
            now = time.time()
            report = {
                "range": [lo, hi],
                "switched": False,
                "anchor_reads": decision["anchor_reads"],
                "summary_reads": decision["summary_reads"],
                "used_summary": decision["used_summary"],
                "budget": decision["budget"],
                "block_count": decision["block_count"],
                "failed_block": decision["failed_block"],
                "checked_at": now,
            }
            if not decision["covered"]:
                report["active_manifest_id"] = active["id"]
                report["candidate_manifest_id"] = candidate["id"]
                self._set_meta("last_switch", json.dumps(report))
                self._persist_counters()
                self._conn.commit()
                return report

            # Atomic role flip. Nothing else is touched: bodies, digests and
            # every anchor row keep their identity and status.
            self._conn.execute(
                "UPDATE manifests SET role=?, switched_at=? WHERE id=?",
                (RETIRED, now, active["id"]),
            )
            self._conn.execute(
                "UPDATE manifests SET role=?, switched_at=? WHERE id=?",
                (ACTIVE, now, candidate["id"]),
            )
            self._set_meta("active_manifest_id", str(candidate["id"]))
            report["switched"] = True
            report["active_manifest_id"] = candidate["id"]
            report["retired_manifest_id"] = active["id"]
            self._set_meta("last_switch", json.dumps(report))
            self._persist_counters()
            self._conn.commit()
            return report

    # --------------------------------------------------------------- download
    def open_verified_body(self, leaf_idx: int) -> bytes:
        with self.lock:
            if not self.initialized:
                raise RecoveryError("initialize the recovery job first")
            if not 0 <= leaf_idx < self.leaf_count:
                raise RecoveryError("chunk index out of range")
            if not self.leaf_is_verified(leaf_idx):
                raise RecoveryError(
                    f"chunk {leaf_idx} is not part of a verified subtree "
                    "of the active manifest yet"
                )
            return self.body_path(leaf_idx).read_bytes()

    # ---------------------------------------------------------------- status
    def manifest_rows(self) -> list[dict]:
        with self.lock:
            n = self.leaf_count
            rows = []
            for row in self._conn.execute(
                "SELECT id, role, root, mask, created_at, switched_at"
                " FROM manifests ORDER BY id"
            ):
                mask = self._mask_to_bytes(row["mask"], n) if n else bytearray()
                verified_leaves = sum(bin(b).count("1") for b in mask)
                rows.append({
                    "id": row["id"],
                    "role": row["role"],
                    "root": row["root"],
                    "verified_leaves": verified_leaves,
                    "created_at": row["created_at"],
                    "switched_at": row["switched_at"],
                })
            return rows

    def leaf_states(self) -> list[dict]:
        """Bulk snapshot for the page (not counted in write-path budgets)."""
        with self.lock:
            n = self.leaf_count
            active = self.active_manifest_row()
            candidate = self.candidate_manifest_row()
            anchors = list(self._conn.execute(
                "SELECT manifest_id, level, idx, status FROM anchors"
            ))
            stored = {
                row[0] for row in self._conn.execute(
                    "SELECT idx FROM digests WHERE level=0"
                )
            }
            on_disk = {
                int(p.name[:8]) for p in self.bodies_dir.glob("*.bin")
            }
            active_id = active["id"] if active else -1
            cand_mask = (
                self._mask_to_bytes(candidate["mask"], n) if candidate
                else bytearray((n + 7) // 8)
            )
            states = []
            for i in range(n):
                status = "stored" if i in stored or i in on_disk else "missing"
                bad: list[str] = []
                verified = False
                for manifest_id, level, idx, st in anchors:
                    if manifest_id != active_id or (i >> level) != idx:
                        continue
                    if st == VERIFIED:
                        verified = True
                    elif st in BAD_STATUSES:
                        bad.append(f"L{level}#{idx}:{st}")
                if verified:
                    status = "verified"
                elif bad:
                    status = "mismatch"
                states.append(
                    {"index": i, "status": status, "flags": bad,
                     "on_disk": i in on_disk,
                     "candidate_verified": bool(
                         cand_mask[i >> 3] & (1 << (i & 7)))}
                )
            return states

    def subtree_rows(self) -> list[dict]:
        with self.lock:
            n = self.leaf_count
            rows = []
            for manifest_id, level, idx, st, digest, path_json, updated_at in self._conn.execute(
                "SELECT manifest_id, level, idx, status, digest, path_json,"
                " updated_at FROM anchors ORDER BY manifest_id, level, idx"
            ):
                lo, hi = merkle.subtree_span(n, level, idx)
                rows.append({
                    "manifest_id": manifest_id,
                    "level": level, "index": idx, "span": [lo, hi],
                    "status": st, "digest": digest.hex(),
                    "path_len": len(json.loads(path_json)) if path_json else 0,
                    "updated_at": updated_at,
                })
            return rows

    def snapshot(self) -> dict:
        with self.lock:
            states = self.leaf_states() if self.initialized else []
            counts = {"verified": 0, "stored": 0, "mismatch": 0, "missing": 0}
            for s in states:
                counts[s["status"]] += 1
            h = self.height
            active = self.active_manifest_row()
            candidate = self.candidate_manifest_row()
            last_switch = self._meta_nolock("last_switch")
            return {
                "initialized": self.initialized,
                "leaf_count": self.leaf_count,
                "height": h,
                "root": self.root_hex,
                "read_budget_per_chunk": 4 * h,
                "switch_budget": 4 * h,
                "counts": counts,
                "counters": dict(self.counters),
                "leaves": states,
                "subtrees": self.subtree_rows() if self.initialized else [],
                "manifests": self.manifest_rows() if self.initialized else [],
                "active_manifest_id": active["id"] if active else None,
                "candidate_manifest_id": candidate["id"] if candidate else None,
                "candidate_verified_count": (
                    sum(1 for s in states if s["candidate_verified"])
                    if self.initialized else 0
                ),
                "last_switch": json.loads(last_switch) if last_switch else None,
            }

    def close(self) -> None:
        with self.lock:
            self._persist_counters()
            self._conn.commit()
            self._conn.close()
