"""End-to-end style tests for the cold-volume recovery service.

Run with the project root on PYTHONPATH and a stdlib-only test runner::

    python -m tests.selftest          # or: python tests/selftest.py
"""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import merkle  # noqa: E402
from app.store import (  # noqa: E402
    BODY_MISMATCH, PENDING, PROOF_INVALID, VERIFIED, RecoveryError,
    RecoveryStore, VerifiedError,
)
from app.web import create_app  # noqa: E402

PASS = 0
FAIL = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ok   {name}")
    else:
        FAIL += 1
        print(f"  FAIL {name} {detail}")


def make_chunks(n: int, size: int = 64) -> list[bytes]:
    return [f"log-chunk-{i:04d}".encode().ljust(size, b".") for i in range(n)]


def proof_for(levels, level, index):
    path, idx = [], index
    for lev in range(level, len(levels) - 1):
        path.append(levels[lev][idx ^ 1])
        idx //= 2
    return path


# ---------------------------------------------------------------- merkle math
def test_merkle_math() -> None:
    print("[merkle math]")
    check("power of two predicate",
          merkle.is_power_of_two(1) and merkle.is_power_of_two(4096)
          and not merkle.is_power_of_two(0) and not merkle.is_power_of_two(6))
    check("height", merkle.tree_height(16) == 4
          and merkle.tree_height(2) == 1)
    chunks = make_chunks(8)
    leaves = [merkle.leaf_digest(c) for c in chunks]
    levels = merkle.build_levels(leaves)
    root = levels[-1][0]

    # valid proof at every level/index authenticates
    ok = True
    for level in range(4):
        for idx in range(1 << (3 - level)):
            p = proof_for(levels, level, idx)
            ok &= merkle.verify_subtree_proof(
                8, level, idx, levels[level][idx], p, root)
            lo, hi = merkle.subtree_span(8, level, idx)
            ok &= (lo, hi) == (idx * (1 << level), (idx + 1) * (1 << level))
    check("every subtree proof verifies + spans correct", ok)

    # tampered digest fails
    bad = bytes(x ^ 0x01 for x in levels[2][0])
    check("tampered subtree digest rejected",
          not merkle.verify_subtree_proof(
              8, 2, 0, bad, proof_for(levels, 2, 0), root))
    # wrong path length rejected
    try:
        merkle.verify_subtree_proof(8, 2, 0, levels[2][0], [], root)
        check("short path rejected", False)
    except merkle.MerkleError:
        check("short path rejected", True)
    # leaf-vs-node domain separation: internal hash cannot equal a leaf hash
    check("domain separation holds",
          merkle.leaf_digest(levels[1][0]) != levels[2][0])


# --------------------------------------------------------------- store rules
def fresh_store() -> RecoveryStore:
    tmp = tempfile.mkdtemp(prefix="recovery-test-")
    return RecoveryStore(tmp)


def test_store_lifecycle() -> None:
    print("[store lifecycle]")
    st = fresh_store()
    n = 8
    chunks = make_chunks(n)
    leaves = [merkle.leaf_digest(c) for c in chunks]
    levels = merkle.build_levels(leaves)
    root = levels[-1][0]

    for bad_n in (0, 3, 7, 4097, 1):
        try:
            st.initialize(bad_n, root.hex())
            check(f"reject leaf_count={bad_n}", False)
        except RecoveryError:
            check(f"reject leaf_count={bad_n}", True)
    try:
        st.initialize(8, "abc")
        check("reject bad root hex", False)
    except RecoveryError:
        check("reject bad root hex", True)
    st.initialize(n, root.hex())
    try:
        st.initialize(n, root.hex())
        check("double init rejected", False)
    except RecoveryError:
        check("double init rejected", True)

    # proof for subtree L2#0 (leaves 0..3) arrives BEFORE bodies
    p = proof_for(levels, 2, 0)
    rep = st.upload_proof(2, 0, levels[2][0], p)
    check("early proof is pending", rep["status"] == PENDING)
    check("proof before bodies does zero digest reads",
          rep["digest_reads"] == 0)

    # upload leaves 0..2: subtree still pending, nothing downloadable
    for i in range(3):
        r = st.upload_chunk(i, chunks[i])
        check(f"chunk {i} not verified yet", not r["verified_now"])
    try:
        st.open_verified_body(0)
        check("download blocked while incomplete", False)
    except RecoveryError:
        check("download blocked while incomplete", True)

    # last body completes subtree -> verified, downloads open
    r = st.upload_chunk(3, chunks[3])
    check("completing body verifies subtree", r["verified_now"]
          and st.leaf_is_verified(0) and st.leaf_is_verified(3))
    check("read budget 4h respected per chunk",
          r["digest_reads"] <= 4 * st.height)
    check("no stored body was re-read", st.counters["body_rereads_total"] == 0)
    check("download returns exact bytes",
          st.open_verified_body(2) == chunks[2])

    # verified chunk cannot be overwritten
    try:
        st.upload_chunk(0, b"nope")
        check("verified overwrite rejected", False)
    except VerifiedError:
        check("verified overwrite rejected", True)


def test_mismatch_and_repair() -> None:
    print("[mismatch + repair]")
    st = fresh_store()
    n = 4
    chunks = make_chunks(n)
    leaves = [merkle.leaf_digest(c) for c in chunks]
    levels = merkle.build_levels(leaves)
    root = levels[-1][0]
    st.initialize(n, root.hex())

    # bodies first, then proof: upload a tampered chunk 0
    bad0 = b"tampered-body!!" + bytes(48)
    st.upload_chunk(0, bad0)
    for i in range(1, n):
        st.upload_chunk(i, chunks[i])
    p = proof_for(levels, 1, 0)  # leaves 0..1
    rep = st.upload_proof(1, 0, levels[1][0], p)
    check("digest mismatch flagged on range", rep["status"] == BODY_MISMATCH)
    states = {s["index"]: s for s in st.leaf_states()}
    check("leaf range marked mismatch",
          states[0]["status"] == "mismatch" and states[1]["status"] == "mismatch")
    check("mismatched range not downloadable",
          not st.leaf_is_verified(0))

    # invalid proof (bad path) marks the range proof_invalid
    bad_path = [bytes(32)] + p[1:]
    rep = st.upload_proof(1, 1, levels[1][1], bad_path)
    check("invalid proof rejected + marked", rep["status"] == PROOF_INVALID)
    check("invalid proof still zero digest reads", rep["digest_reads"] == 0)

    # re-upload the good unverified chunk 0 -> anchor flips to verified
    before = st.counters["chunk_overwrites"]
    rep = st.upload_chunk(0, chunks[0])
    check("unverified chunk re-upload accepted",
          st.counters["chunk_overwrites"] == before + 1)
    check("repair flips subtree to verified", rep["verified_now"])
    check("mismatch cleared",
          all(s["status"] != "mismatch" for s in st.leaf_states()
              if s["index"] in (0, 1)))
    check("repaired body exact", st.open_verified_body(0) == chunks[0])

    # replacing an unverified chunk does not corrupt sibling state
    st2 = fresh_store()
    st2.initialize(n, root.hex())
    st2.upload_chunk(0, bad0)
    st2.upload_chunk(0, chunks[0])  # overwrite while unverified
    st2.upload_chunk(1, chunks[1])
    st2.upload_proof(1, 0, levels[1][0], proof_for(levels, 1, 0))
    check("overwrite path ends verified", st2.leaf_is_verified(0))


def test_read_budget_and_no_body_reread() -> None:
    print("[read budget + no body re-read]")
    n = 4096
    st = fresh_store()
    chunks = make_chunks(n, size=32)
    leaves = [merkle.leaf_digest(c) for c in chunks]
    levels = merkle.build_levels(leaves)
    st.initialize(n, levels[-1][0].hex())
    h = st.height
    check("height of 4096 leaves", h == 12)

    # plant a sentinel: any read of a stored body file during upload fails
    real_open = io.open
    bodies = st.bodies_dir

    def guarded_open(file, mode="r", *a, **kw):
        if str(file).startswith(str(bodies)) and any(
                ch in mode for ch in ("r", "+")):
            raise AssertionError(f"stored body was re-opened: {file} mode={mode}")
        return real_open(file, mode, *a, **kw)

    import builtins
    builtins.open = guarded_open
    try:
        observed = []
        # fill leaves 0..511; measure every upload
        for i in range(512):
            r = st.upload_chunk(i, chunks[i])
            observed.append(r["digest_reads"])
        # one mid-tree overwrite of an unverified leaf
        st.upload_chunk(10, chunks[10])
    finally:
        builtins.open = real_open

    check("all uploads within 4h budget", max(observed) <= 4 * h)
    check("actual reads <= h (one sibling per level)", max(observed) <= h)
    check("body re-read counter stays zero",
          st.counters["body_rereads_total"] == 0)

    # whole-root proof completes the entire volume once all bodies exist
    for i in range(512, n):
        st.upload_chunk(i, chunks[i])
    rep = st.upload_proof(h, 0, levels[-1][0], [])
    check("root-level proof verifies full volume", rep["status"] == VERIFIED)
    check("every leaf verified",
          all(s["status"] == "verified" for s in st.leaf_states()))


def test_persistence_across_restart() -> None:
    print("[persistence across restart]")
    data_dir = tempfile.mkdtemp(prefix="recovery-restart-")
    n = 8
    chunks = make_chunks(n)
    leaves = [merkle.leaf_digest(c) for c in chunks]
    levels = merkle.build_levels(leaves)

    st = RecoveryStore(data_dir)
    st.initialize(n, levels[-1][0].hex())
    st.upload_proof(2, 1, levels[2][1], proof_for(levels, 2, 1))  # leaves 4..7
    for i in (4, 5, 7):  # note 6 missing: pending survives restart
        st.upload_chunk(i, chunks[i])
    st.upload_chunk(0, chunks[0])  # unverified, no anchor
    reads_before = st.counters["digest_reads_total"]
    st.close()

    st2 = RecoveryStore(data_dir)
    check("root survives restart", st2.root_hex == levels[-1][0].hex())
    check("counters survive restart",
          st2.counters["digest_reads_total"] == reads_before)
    check("verified/pending anchors survive restart",
          {r["index"]: r["status"] for r in st2.subtree_rows()
           if r["level"] == 2} == {1: PENDING})
    check("bodies (unverified too) survive restart",
          st2.body_path(0).is_file() and st2.body_path(6).exists() is False)

    # resume: supply missing chunk 6, subtree verifies without re-reading 4/5/7
    before_reread = st2.counters["body_rereads_total"]
    rep = st2.upload_chunk(6, chunks[6])
    check("resumed upload verifies subtree", rep["verified_now"])
    check("resume never re-reads earlier bodies",
          st2.counters["body_rereads_total"] == before_reread == 0)
    check("unverified leaf 0 still resumable",
          not st2.leaf_is_verified(0))
    st2.close()


# ------------------------------------------------------------------- Flask e2e
def test_flask_end_to_end() -> None:
    print("[flask end-to-end + restart]")
    data_dir = tempfile.mkdtemp(prefix="recovery-web-")
    app = create_app(data_dir)
    client = app.test_client()

    check("healthz", client.get("/healthz").get_json()["ok"])
    n = 8
    chunks = make_chunks(n)
    leaves = [merkle.leaf_digest(c) for c in chunks]
    levels = merkle.build_levels(leaves)
    root = levels[-1][0].hex()

    r = client.post("/init", json={"leaf_count": n, "root": root})
    check("init json", r.status_code == 200 and r.get_json()["ok"])
    r = client.post("/init", json={"leaf_count": n, "root": root})
    check("re-init refused", r.status_code == 400)
    r = client.post("/init", json={"leaf_count": 6, "root": root})
    check("non-power-of-two refused at HTTP layer", r.status_code == 400)

    # proofs first
    for j in range(2):
        r = client.post("/proofs", json={
            "level": 2, "index": j,
            "digest": levels[2][j].hex(),
            "path": [p.hex() for p in proof_for(levels, 2, j)],
        }, headers={"Accept": "application/json"})
        check(f"proof L2#{j} pending",
              r.status_code == 200
              and r.get_json()["report"]["status"] == PENDING)

    # bodies via multipart
    for i, body in enumerate(chunks):
        r = client.post(
            "/chunks",
            data={"index": str(i),
                  "body": (io.BytesIO(body), f"chunk_{i}.bin")},
            content_type="multipart/form-data",
            headers={"X-Requested-With": "fetch"},
        )
        check(f"chunk {i} upload 2xx", r.status_code == 200)
    snap = client.get("/snapshot").get_json()
    check("all verified via proofs-first",
          snap["counts"]["verified"] == n)

    # download works and is exact
    r = client.get("/download/3")
    check("verified download 200 + exact",
          r.status_code == 200 and r.data == chunks[3])
    r = client.get("/download/999",
                   headers={"X-Requested-With": "fetch"})
    check("out-of-range download refused", r.status_code == 403)

    # verified overwrite -> 409
    r = client.post(
        "/chunks",
        data={"index": "0", "body": (io.BytesIO(b"x"), "x.bin")},
        content_type="multipart/form-data",
        headers={"X-Requested-With": "fetch"},
    )
    check("verified overwrite HTTP 409", r.status_code == 409)

    # HTML page renders
    r = client.get("/")
    check("status page renders", r.status_code == 200
          and "冷卷 Merkle 恢复台".encode() in r.data)

    # simulate process restart: new app, same data directory
    app.extensions["recovery_store"].close()
    app2 = create_app(data_dir)
    c2 = app2.test_client()
    snap = c2.get("/snapshot").get_json()
    check("state survives app restart", snap["counts"]["verified"] == n)
    check("counters survive app restart",
          snap["counters"]["chunk_uploads"] == n)
    r = c2.get("/download/0")
    check("download after restart exact", r.data == chunks[0])
    app2.extensions["recovery_store"].close()


def main() -> int:
    t0 = time.time()
    test_merkle_math()
    test_store_lifecycle()
    test_mismatch_and_repair()
    test_read_budget_and_no_body_reread()
    test_persistence_across_restart()
    test_flask_end_to_end()
    print(f"\n{PASS} passed, {FAIL} failed, {time.time() - t0:.1f}s")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
