"""End-to-end style tests for the cold-volume recovery service.

Run with the project root on PYTHONPATH and a stdlib-only test runner::

    python -m tests.selftest          # or: python tests/selftest.py
"""

from __future__ import annotations

import io
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import merkle  # noqa: E402
from app.store import (  # noqa: E402
    ACTIVE, BODY_MISMATCH, CANDIDATE, PENDING, PROOF_INVALID, RETIRED,
    VERIFIED, RecoveryError, RecoveryStore, VerifiedError,
    canonical_blocks,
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


# -------------------------------------------------- correction manifests
def make_alt_chunks(n: int, size: int = 64) -> list[bytes]:
    """A second, distinct deterministic volume with the same chunk count."""
    return [f"corrected-log-{i:04d}".encode().ljust(size, b"#")
            for i in range(n)]


def tree_of(chunks: list[bytes]):
    leaves = [merkle.leaf_digest(c) for c in chunks]
    return leaves, merkle.build_levels(leaves)


def test_canonical_blocks() -> None:
    print("[canonical dyadic blocks]")
    # exhaustive structural check for small trees; count bound for the max tree
    for n in (2, 4, 8, 16, 32, 64, 128):
        h = merkle.tree_height(n)
        for lo in range(n):
            for hi in range(lo + 1, n + 1):
                blocks = canonical_blocks(lo, hi)
                check_cover = (blocks[0][0] == lo and blocks[-1][1] == hi)
                for (a, c), (d, _e) in zip(blocks, blocks[1:]):
                    check_cover &= c == d
                for a, c in blocks:
                    w = c - a
                    check_cover &= (w & (w - 1)) == 0 and a % w == 0
                check_cover &= len(blocks) <= 2 * h
                if not check_cover:
                    check(f"blocks[{lo},{hi}) on n={n}", False, str(blocks))
                    return
    n = 4096
    h = merkle.tree_height(n)
    worst = max(
        len(canonical_blocks(lo, hi))
        for lo in range(n) for hi in range(lo + 1, n + 1)
    )
    check("worst block count <= 2h <= 4h (n=4096)",
          worst <= 2 * h <= 4 * h, f"worst={worst}, 2h={2 * h}")


def test_candidate_lifecycle_and_switch() -> None:
    print("[correction manifest: register, dual verification, switch]")
    st = fresh_store()
    n = 16
    chunks_a = make_chunks(n)
    chunks_b = make_alt_chunks(n)
    _, levels_a = tree_of(chunks_a)
    _, levels_b = tree_of(chunks_b)
    root_a, root_b = levels_a[-1][0], levels_b[-1][0]
    st.initialize(n, root_a.hex())

    # registration rules
    try:
        st.register_candidate(root_a.hex())
        check("identical correction root rejected", False)
    except RecoveryError:
        check("identical correction root rejected", True)
    reg = st.register_candidate(root_b.hex())
    cand_id = reg["manifest_id"]
    check("candidate registered with same chunk count",
          reg["role"] == CANDIDATE and reg["leaf_count"] == n)
    try:
        st.register_candidate(root_b.hex())
        check("second candidate rejected", False)
    except RecoveryError:
        check("second candidate rejected", True)
    rows = {r["id"]: r["role"] for r in st.manifest_rows()}
    check("roles are one active + one candidate",
          sorted(rows.values()) == [ACTIVE, CANDIDATE])

    # supply continues under the active manifest while proofs go to both:
    # file four L2 subtree proofs per manifest (multi-proof whole-range stitch)
    for j in range(4):
        st.upload_proof(2, j, levels_a[2][j], proof_for(levels_a, 2, j),
                        manifest_ref=ACTIVE)
        rep = st.upload_proof(2, j, levels_b[2][j],
                              proof_for(levels_b, 2, j),
                              manifest_ref=CANDIDATE)
        check(f"candidate proof {j} pending before bodies",
              rep["status"] == PENDING and rep["manifest_id"] == cand_id)

    # upload corrected bodies (identical indices; shared body files)
    for i in range(n):
        st.upload_chunk(i, chunks_b[i])
    snap = st.snapshot()
    check("candidate proofs now verify every leaf",
          snap["candidate_verified_count"] == n)
    check("active manifest verifies nothing (different bodies)",
          snap["counts"]["verified"] == 0
          and all(not st.leaf_is_verified(i) for i in range(n)))
    check("downloads still gated by active manifest",
          all(_blocked(st, i) for i in range(n)))

    # the candidate covers [0,4): validate the read accounting on a switch
    # that resolves on a small dyadic block.
    rep = st.switch_manifest(0, 4)
    check("covered interval switches", rep["switched"]
          and rep["anchor_reads"] <= 4 * st.height
          and rep["summary_reads"] == 0)
    check("switch flips roles only",
          st.active_manifest_row()["id"] == cand_id)
    roles = {r["id"]: r["role"] for r in st.manifest_rows()}
    check("old manifest retired", roles[1] == RETIRED)

    # late proof for the retired manifest cannot change the new result
    try:
        st.upload_proof(0, 0, levels_a[0][0], proof_for(levels_a, 0, 0),
                        manifest_ref=1)
        check("late proof on retired manifest refused", False)
    except VerifiedError:
        check("late proof on retired manifest refused", True)

    # new downloads follow the new manifest and return the corrected bodies
    check("new manifest releases downloads",
          st.open_verified_body(7) == chunks_b[7])
    check("all leaves downloadable after switch",
          all(st.leaf_is_verified(i) for i in range(n)))
    # counters within budget and zero body re-reads throughout
    check("no body re-read during whole workflow",
          st.counters["body_rereads_total"] == 0)


def _blocked(st: RecoveryStore, idx: int) -> bool:
    try:
        st.open_verified_body(idx)
        return False
    except RecoveryError:
        return True


def test_switch_rejected_when_interval_incomplete() -> None:
    print("[switch rejection keeps the original manifest]")
    st = fresh_store()
    n = 8
    chunks_a = make_chunks(n)
    chunks_b = make_alt_chunks(n)
    _, levels_a = tree_of(chunks_a)
    _, levels_b = tree_of(chunks_b)
    st.initialize(n, levels_a[-1][0].hex())
    cand_id = st.register_candidate(levels_b[-1][0].hex())["manifest_id"]

    # candidate only authenticates leaves 0..3 (one L2 proof + those bodies)
    st.upload_proof(2, 0, levels_b[2][0], proof_for(levels_b, 2, 0),
                    manifest_ref=CANDIDATE)
    for i in range(4):
        st.upload_chunk(i, chunks_b[i])
    # keep the active side alive: an active proof over 4..7 with original bodies
    st.upload_proof(2, 1, levels_a[2][1], proof_for(levels_a, 2, 1),
                    manifest_ref=ACTIVE)
    for i in range(4, 8):
        st.upload_chunk(i, chunks_a[i])
    check("active supply continues during preparation",
          st.leaf_is_verified(5) and not st.leaf_is_verified(0))

    # the required continuous interval spans a not-yet-covered leaf
    rep = st.switch_manifest(0, 8)
    check("partial coverage blocks the switch", not rep["switched"])
    check("rejection leaves the active manifest in place",
          st.active_manifest_row()["id"] != cand_id
          and st.candidate_manifest_row() is not None)
    check("rejection reports a failed dyadic block",
          rep["failed_block"] is not None)
    check("rejection stayed inside the 4h record budget",
          rep["anchor_reads"] <= 4 * st.height
          and rep["summary_reads"] == 1)  # fallback summary consulted once

    # a sub-interval that IS fully covered may switch
    rep2 = st.switch_manifest(0, 4)
    check("covered sub-interval switches", rep2["switched"]
          and st.active_manifest_row()["id"] == cand_id)
    # leaves 4..7 never passed the new manifest: bodies retained, retransmittable
    check("unverified-under-new bodies retained on disk",
          st.body_path(5).is_file())
    check("leaf 5 not released by the new manifest",
          not st.leaf_is_verified(5))
    # retransmit corrected body 5..7 + matching proof, then it verifies
    st.upload_proof(2, 1, levels_b[2][1], proof_for(levels_b, 2, 1))
    for i in range(4, 8):
        st.upload_chunk(i, chunks_b[i])
    check("retained bodies retransmitted and verified under new manifest",
          all(st.leaf_is_verified(i) for i in range(n)))
    check("retransmission never re-read bodies",
          st.counters["body_rereads_total"] == 0)


def test_retransmission_during_preparation() -> None:
    print("[preparation-period retransmission against both manifests]")
    st = fresh_store()
    n = 4
    chunks_a = make_chunks(n)
    chunks_b = make_alt_chunks(n)
    _, levels_a = tree_of(chunks_a)
    _, levels_b = tree_of(chunks_b)
    st.initialize(n, levels_a[-1][0].hex())
    st.register_candidate(levels_b[-1][0].hex())
    # L1 proofs on both manifests
    for j in range(2):
        st.upload_proof(1, j, levels_a[1][j], proof_for(levels_a, 1, j))
        st.upload_proof(1, j, levels_b[1][j],
                        proof_for(levels_b, 1, j), manifest_ref=CANDIDATE)

    # wrong body for chunk 0 (plus chunk 1 so the L1 subtree is derivable).
    # chunk 1 already matches the corrected volume, so the candidate anchor
    # can be evaluated; the bad chunk 0 must keep both manifests non-verified.
    st.upload_chunk(0, b"wrong-bytes!!".ljust(64, b"!"))
    st.upload_chunk(1, chunks_b[1])
    rows = {(r["manifest_id"], r["status"])
            for r in st.subtree_rows()
            if r["level"] == 1 and r["index"] == 0}
    manifest_ids = {mid for mid, _st in rows}
    check("bad body prevents verification on both manifests",
          manifest_ids == {1, 2}
          and all(st_ != VERIFIED for _mid, st_ in rows))
    check("active manifest flags body_mismatch",
          any(st_ == BODY_MISMATCH for _mid, st_ in rows))
    overwrites = st.counters["chunk_overwrites"]
    st.upload_chunk(0, chunks_b[0])
    check("unverified overwrite accepted during preparation",
          st.counters["chunk_overwrites"] == overwrites + 1)

    # finish with corrected bodies: candidate verifies, active mismatches
    for i in range(1, n):
        st.upload_chunk(i, chunks_b[i])
    snap = st.snapshot()
    check("candidate fully verified, active fully mismatched",
          snap["candidate_verified_count"] == n
          and snap["counts"]["mismatch"] == n)
    # active manifest mismatch blocks downloads even though bodies exist
    check("download blocked while active manifest mismatches",
          _blocked(st, 0))
    rep = st.switch_manifest(0, n)
    check("switch after preparation succeeds", rep["switched"])
    check("downloads exact corrected bytes",
          st.open_verified_body(0) == chunks_b[0])


def test_switch_budget_and_summary_path() -> None:
    print("[switch read budget: record path and summary fallback]")
    # leaf-level proofs over the full 4096-tree: the record path exhausts 4h
    # anchor rows and must fall back to the coverage summary.
    n = 4096
    st = fresh_store()
    chunks = make_chunks(n, size=32)
    leaves, levels = tree_of(chunks)
    st.initialize(n, levels[-1][0].hex())
    alt = make_alt_chunks(n, size=32)
    _, levels_alt = tree_of(alt)
    st.register_candidate(levels_alt[-1][0].hex())
    cand = st.candidate_manifest_row()
    # one leaf proof per chunk on the candidate, then all corrected bodies
    for i in range(n):
        st.upload_proof(0, i, levels_alt[0][i],
                        proof_for(levels_alt, 0, i), manifest_ref=CANDIDATE)
    for i in range(n):
        st.upload_chunk(i, alt[i])
    h = st.height
    rep = st.switch_manifest(0, n)
    check("full-range leaf proofs trigger summary fallback",
          rep["used_summary"] and rep["summary_reads"] == 1
          and rep["anchor_reads"] <= 4 * h)
    check("summary path still switches correctly", rep["switched"]
          and st.active_manifest_row()["id"] == cand["id"])
    check("persisted switch counters within budget",
          st.counters["last_switch_anchor_reads"] <= 4 * h
          and st.counters["switch_summary_reads_total"] >= 1)

    # coarse proofs on a fresh small store use the pure record path (0 summary)
    st2 = fresh_store()
    n2 = 16
    a = make_chunks(n2)
    b = make_alt_chunks(n2)
    _, la = tree_of(a)
    _, lb = tree_of(b)
    st2.initialize(n2, la[-1][0].hex())
    st2.register_candidate(lb[-1][0].hex())
    for j in range(4):
        st2.upload_proof(2, j, lb[2][j], proof_for(lb, 2, j),
                         manifest_ref=CANDIDATE)
    for i in range(n2):
        st2.upload_chunk(i, b[i])
    rep2 = st2.switch_manifest(1, 15)  # awkward interval: 6 dyadic blocks
    check("coarse proofs decide via records only",
          rep2["switched"] and rep2["summary_reads"] == 0
          and rep2["anchor_reads"] >= rep2["block_count"]
          and rep2["anchor_reads"] <= 4 * st2.height)


def test_candidate_restart_and_cancel() -> None:
    print("[candidate restart persistence + cancellation]")
    data_dir = tempfile.mkdtemp(prefix="recovery-cand-")
    n = 8
    chunks_a = make_chunks(n)
    chunks_b = make_alt_chunks(n)
    _, levels_a = tree_of(chunks_a)
    _, levels_b = tree_of(chunks_b)
    st = RecoveryStore(data_dir)
    st.initialize(n, levels_a[-1][0].hex())
    cand_id = st.register_candidate(levels_b[-1][0].hex())["manifest_id"]
    st.upload_proof(2, 0, levels_b[2][0], proof_for(levels_b, 2, 0),
                    manifest_ref=CANDIDATE)
    for i in range(4):
        st.upload_chunk(i, chunks_b[i])
    st.close()

    st2 = RecoveryStore(data_dir)
    snap = st2.snapshot()
    check("both manifests survive restart",
          {m["role"] for m in snap["manifests"]} == {ACTIVE, CANDIDATE}
          and snap["candidate_manifest_id"] == cand_id)
    check("candidate verification survives restart",
          snap["candidate_verified_count"] == 4)
    rep = st2.switch_manifest(0, 4)
    check("preparation can conclude after restart", rep["switched"]
          and st2.active_manifest_row()["id"] == cand_id)
    st2.close()

    # cancellation path on another store
    st3 = fresh_store()
    st3.initialize(n, levels_a[-1][0].hex())
    cid = st3.register_candidate(levels_b[-1][0].hex())["manifest_id"]
    st3.upload_proof(1, 0, levels_b[1][0], proof_for(levels_b, 1, 0),
                     manifest_ref=CANDIDATE)
    st3.cancel_candidate()
    check("cancel removes candidate and its anchors",
          st3.candidate_manifest_row() is None
          and all(r["manifest_id"] != cid for r in st3.subtree_rows()))
    try:
        st3.cancel_candidate()
        check("cancel without candidate rejected", False)
    except RecoveryError:
        check("cancel without candidate rejected", True)


def test_legacy_v1_schema_migration() -> None:
    print("[legacy v1 database migration]")
    data_dir = tempfile.mkdtemp(prefix="recovery-v1-")
    import sqlite3
    n = 8
    chunks = make_chunks(n)
    _, levels = tree_of(chunks)
    # hand-build a v1 database (anchors without manifest_id, root in meta)
    db = Path(data_dir) / "recovery.db"
    conn = sqlite3.connect(db)
    conn.executescript(
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
        "CREATE TABLE digests (level INTEGER NOT NULL, idx INTEGER NOT NULL,"
        " digest BLOB NOT NULL, PRIMARY KEY (level, idx));"
        "CREATE TABLE anchors (level INTEGER NOT NULL, idx INTEGER NOT NULL,"
        " status TEXT NOT NULL, digest BLOB NOT NULL, path_json TEXT NOT NULL"
        " DEFAULT '', updated_at REAL NOT NULL, PRIMARY KEY (level, idx));"
        "CREATE TABLE counters (key TEXT PRIMARY KEY, value INTEGER NOT NULL);"
    )
    conn.execute("INSERT INTO meta VALUES('leaf_count', ?)", (str(n),))
    conn.execute("INSERT INTO meta VALUES('root', ?)", (levels[-1][0].hex(),))
    conn.execute(
        "INSERT INTO anchors VALUES(2, 1, ?, ?, '', 1.0)",
        (PENDING, levels[2][1]),
    )
    conn.commit()
    conn.close()

    st = RecoveryStore(data_dir)
    check("v1 store comes up initialized", st.initialized
          and st.leaf_count == n)
    row = st.active_manifest_row()
    check("v1 root migrated into an active manifest",
          row is not None and row["role"] == ACTIVE
          and row["root"] == levels[-1][0].hex())
    rows = st.subtree_rows()
    check("v1 anchors migrated under the active manifest",
          len(rows) == 1 and rows[0]["status"] == PENDING
          and rows[0]["manifest_id"] == row["id"])
    # resume works on the migrated store
    for i in (4, 5, 7):
        st.upload_chunk(i, chunks[i])
    rep = st.upload_chunk(6, chunks[6])
    check("migrated anchor verifies after resume", rep["verified_now"])
    st.close()


# --------------------------------------------------- correction Flask e2e
def test_flask_correction_flow() -> None:
    print("[flask correction manifest end-to-end]")
    data_dir = tempfile.mkdtemp(prefix="recovery-web-cand-")
    app = create_app(data_dir)
    client = app.test_client()
    n = 8
    chunks_a = make_chunks(n)
    chunks_b = make_alt_chunks(n)
    _, levels_a = tree_of(chunks_a)
    _, levels_b = tree_of(chunks_b)

    r = client.post("/init", json={"leaf_count": n,
                                   "root": levels_a[-1][0].hex()})
    check("init original manifest", r.status_code == 200)
    r = client.post("/manifests", json={"root": levels_b[-1][0].hex()})
    check("register candidate via HTTP", r.status_code == 200
          and r.get_json()["report"]["role"] == CANDIDATE)

    # dual proofs: proofs-first on both manifests
    for j in range(2):
        for role, levels in ((ACTIVE, levels_a), (CANDIDATE, levels_b)):
            r = client.post("/proofs", json={
                "level": 2, "index": j, "manifest": role,
                "digest": levels[2][j].hex(),
                "path": [p.hex() for p in proof_for(levels, 2, j)],
            }, headers={"Accept": "application/json"})
            check(f"proof {role} L2#{j}", r.status_code == 200
                  and r.get_json()["report"]["status"] == PENDING)

    # supply original bodies first: active verifies, candidate stays pending-ish
    for i, body in enumerate(chunks_a):
        client.post("/chunks",
                    data={"index": str(i),
                          "body": (io.BytesIO(body), f"c{i}.bin")},
                    content_type="multipart/form-data",
                    headers={"X-Requested-With": "fetch"})
    snap = client.get("/snapshot").get_json()
    check("active manifest verifies original bodies",
          snap["counts"]["verified"] == n
          and snap["candidate_verified_count"] == 0)
    check("download open under active manifest",
          client.get("/download/2").data == chunks_a[2])

    # retransmit corrected bodies: active-verified chunks are 409-protected
    r = client.post("/chunks",
                    data={"index": "0",
                          "body": (io.BytesIO(chunks_b[0]), "c0.bin")},
                    content_type="multipart/form-data",
                    headers={"X-Requested-With": "fetch"})
    check("active-verified overwrite still HTTP 409", r.status_code == 409)

    # a switch over the candidate cannot pass: candidate has no verified leaf
    r = client.post("/switch", json={"lo": 0, "hi": n})
    check("failing switch is 200 with switched=false",
          r.status_code == 200 and not r.get_json()["report"]["switched"])
    check("failed switch keeps active manifest",
          client.get("/snapshot").get_json()["active_manifest_id"] == 1)

    # reset and run the successful path cleanly: corrected bodies only
    client.post("/reset", json={})
    client.post("/init", json={"leaf_count": n,
                               "root": levels_a[-1][0].hex()})
    cand2 = client.post("/manifests",
                        json={"root": levels_b[-1][0].hex()}).get_json()
    cand2_id = cand2["report"]["manifest_id"]
    for j in range(2):
        client.post("/proofs", json={
            "level": 2, "index": j, "manifest": "candidate",
            "digest": levels_b[2][j].hex(),
            "path": [p.hex() for p in proof_for(levels_b, 2, j)],
        })
    for i, body in enumerate(chunks_b):
        client.post("/chunks",
                    data={"index": str(i),
                          "body": (io.BytesIO(body), f"c{i}.bin")},
                    content_type="multipart/form-data",
                    headers={"X-Requested-With": "fetch"})
    r = client.post("/switch", json={"lo": 0, "hi": n})
    rep = r.get_json()["report"]
    check("successful switch over HTTP", r.status_code == 200
          and rep["switched"] and rep["anchor_reads"] <= 4 * 3)
    check("new manifest is now active",
          client.get("/snapshot").get_json()["active_manifest_id"] == cand2_id)

    # late proof to the retired manifest is refused with 409
    retired_id = next(
        m["id"] for m in client.get("/snapshot").get_json()["manifests"]
        if m["role"] == RETIRED
    )
    r = client.post("/proofs", json={
        "level": 0, "index": 0, "manifest": str(retired_id),
        "digest": levels_a[0][0].hex(),
        "path": [p.hex() for p in proof_for(levels_a, 0, 0)],
    }, headers={"Accept": "application/json"})
    check("retired-manifest proof HTTP 409", r.status_code == 409)
    # an unknown manifest id is a plain 400
    r = client.post("/proofs", json={
        "level": 0, "index": 0, "manifest": "999",
        "digest": levels_a[0][0].hex(),
        "path": [p.hex() for p in proof_for(levels_a, 0, 0)],
    }, headers={"Accept": "application/json"})
    check("unknown manifest id HTTP 400", r.status_code == 400)
    # bad range inputs are 400, not crashes
    check("inverted range rejected",
          client.post("/switch", json={"lo": 4, "hi": 2}).status_code == 400)
    check("out-of-tree range rejected",
          client.post("/switch", json={"lo": 0, "hi": n + 1}).status_code == 400)
    # page renders the correction panel
    r = client.get("/")
    check("page renders manifest panel + switch result",
          r.status_code == 200
          and "封存单".encode() in r.data
          and "retired".encode() in r.data)
    app.extensions["recovery_store"].close()


def main() -> int:
    t0 = time.time()
    test_merkle_math()
    test_store_lifecycle()
    test_mismatch_and_repair()
    test_read_budget_and_no_body_reread()
    test_persistence_across_restart()
    test_flask_end_to_end()
    test_canonical_blocks()
    test_candidate_lifecycle_and_switch()
    test_switch_rejected_when_interval_incomplete()
    test_retransmission_during_preparation()
    test_switch_budget_and_summary_path()
    test_candidate_restart_and_cancel()
    test_legacy_v1_schema_migration()
    test_flask_correction_flow()
    print(f"\n{PASS} passed, {FAIL} failed, {time.time() - t0:.1f}s")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
