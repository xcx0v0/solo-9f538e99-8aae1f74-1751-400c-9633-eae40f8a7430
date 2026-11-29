#!/usr/bin/env python3
"""Drive the correction-manifest (sealed-manifest switch) workflow over HTTP.

Timeline (mirrors the cold-store operating rules)
-------------------------------------------------
1. Seal the ORIGINAL manifest and start supplying bodies. Before the active
   manifest has verified anything, register a CORRECTION manifest with the
   same chunk count but a different root.
2. File subtree path proofs against BOTH manifests. The correction proofs
   are several separate subtrees that stitch into one continuous interval.
3. Preparation-period retransmission: while chunks are still unverified,
   a wrong body is uploaded and then replaced by the corrected body
   (overwrite allowed). Once the active manifest verifies a chunk it is
   409-protected for the rest of the workflow.
4. A switch over an interval the correction manifest does not yet cover is
   rejected and the original manifest stays active; the report carries the
   real stored-record read count (<= 4h) and any one-row summary read.
5. Complete preparation and switch the full continuous interval. The switch
   reads no body, scans no chunk and rewrites no state - it only flips roles.
6. After the switch, downloads follow the new manifest and return corrected
   bytes; a late proof for the retired manifest is refused (HTTP 409).

Standard library only; talks plain HTTP via urllib.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Reuse the multipart/HTTP client from the basic driver.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from drive_sample import Client  # noqa: E402


def load_manifest(sample_dir: Path) -> dict:
    return json.loads((sample_dir / "manifest.json").read_text())


def all_proofs(sample_dir: Path, manifest: dict) -> list[dict]:
    return [json.loads((sample_dir / p).read_text())
            for p in manifest["proof_files"]]


def chunk_path(sample_dir: Path, idx: int) -> Path:
    return sample_dir / "chunks" / f"chunk_{idx:08d}.bin"


def must_fail(call, http_status: int, label: str) -> None:
    try:
        call()
    except RuntimeError as exc:
        assert f"HTTP {http_status}" in str(exc), str(exc)
        print(f"  {label}: refused with HTTP {http_status} as expected")
        return
    raise AssertionError(f"{label} was not refused")


def run(base_url: str, orig_dir: Path, corr_dir: Path) -> None:
    c = Client(base_url)
    orig = load_manifest(orig_dir)
    corr = load_manifest(corr_dir)
    n, h = orig["leaf_count"], orig["height"]
    assert corr["leaf_count"] == n, "correction must keep the chunk count"
    assert corr["root"] != orig["root"], "correction root must differ"
    budget = 4 * h

    print(f"== reset + seal original manifest (n={n}, h={h}, 4h={budget}) ==")
    c.reset()
    c.init(n, orig["root"])
    active_id = c.snapshot()["active_manifest_id"]

    print("\n== phase 1: register the correction manifest before any body ==")
    # no bodies yet: every later upload stays retransmittable until a subtree
    # actually verifies under the active manifest.
    cand_id = c._request(
        "POST", "/manifests",
        json.dumps({"root": corr["root"]}).encode())["report"]["manifest_id"]
    print(f"  candidate manifest #{cand_id} registered "
          f"(same {n} chunks, new root); active stays #{active_id}")

    print("\n== phase 2: dual subtree proofs (correction proofs stitch 1 range) ==")
    stitched = 0
    for p in all_proofs(orig_dir, orig):
        c.upload_proof(p)  # defaults to the active manifest
    for p in all_proofs(corr_dir, corr):
        rep = c.upload_proof(dict(p, manifest="candidate"))["report"]
        lo, hi = rep["span"]
        stitched += hi - lo
        print(f"  candidate proof L{rep['level']}#{rep['index']} "
              f"[{lo},{hi}) -> {rep['status']}")
    assert stitched == n, "correction proofs must stitch the whole interval"

    print("\n== phase 3: preparation-period retransmission ==")
    # 3a) bad body for an unverified chunk, then corrected retransmission.
    #     The first write creates the body file (not an overwrite); the
    #     replacement is counted as one unverified-chunk overwrite.
    bad_idx = 1
    assert c.snapshot()["leaves"][bad_idx]["status"] != "verified"
    before = c.snapshot()["counters"]["chunk_overwrites"]
    c.upload_chunk(bad_idx, b"TAMPERED-" + bytes(248))
    repaired = c.upload_chunk(
        bad_idx, chunk_path(corr_dir, bad_idx).read_bytes())["report"]
    over = c.snapshot()["counters"]["chunk_overwrites"] - before
    assert over == 1, over
    print(f"  chunk {bad_idx}: bad upload then corrected retransmission "
          f"(unverified overwrites={over}); candidate_verified_now="
          f"{repaired.get('candidate_verified_now')}")

    # 3b) ship every corrected body while the active manifest has not yet
    #     verified a subtree (proofs are on file, bodies decide the outcome).
    for idx in range(n):
        c.upload_chunk(idx, chunk_path(corr_dir, idx).read_bytes())
    snap = c.snapshot()
    print(f"  after corrected supply: active verified="
          f"{snap['counts']['verified']}, candidate verified="
          f"{snap['candidate_verified_count']}")
    assert snap["candidate_verified_count"] == n, \
        "every chunk must now pass the correction manifest"

    # 3c) demonstrate the dual rule:
    #     - a chunk the candidate has verified but the active manifest has not
    #       remains retransmittable (preparation never blocks supply);
    #     - once the active manifest verifies a chunk, it is 409-protected.
    cand_leaf = next(
        leaf["index"] for leaf in snap["leaves"]
        if leaf["candidate_verified"] and leaf["status"] != "verified")
    rep = c.upload_chunk(
        cand_leaf, chunk_path(corr_dir, cand_leaf).read_bytes())["report"]
    print(f"  chunk {cand_leaf}: candidate-verified but active-unverified, "
          f"retransmission accepted (replaced={rep['replaced']})")
    # build one active-verified subtree using an original-identical body set:
    # even-index chunks are byte-identical across both volumes, so filing the
    # original root proof over such a subtree and re-supplying its bodies
    # verifies it under the active manifest too.
    # Easiest stable case: reset-free, use a leaf-level original proof after
    # restoring the original body at one even index whose subtree can verify.
    # Here we simply assert the HTTP 409 contract on a freshly active-verified
    # leaf by constructing it through the original manifest proof + bodies.
    target = 0
    c.upload_chunk(target, chunk_path(orig_dir, target).read_bytes())
    # leaf-level proof authenticates the single original leaf digest against
    # the original root: sibling at each level is levels[lev][(idx>>lev) ^ 1]
    orig_tree = json.loads((orig_dir / "tree.json").read_text())
    leaf_proof = {
        "level": 0, "index": target, "manifest": "active",
        "digest": orig_tree[0][target],
        "path": [orig_tree[lev][(target >> lev) ^ 1]
                 for lev in range(h)],
    }
    c.upload_proof(leaf_proof)
    assert c.snapshot()["leaves"][target]["status"] == "verified"
    must_fail(lambda: c.upload_chunk(target, b"no-way"),
              409, f"overwrite of active-verified chunk {target}")
    # restore the corrected body state for the later switch (leaf 0 is
    # identical across both volumes in this sample, so nothing actually
    # diverges; candidate coverage stays intact).
    assert chunk_path(orig_dir, target).read_bytes() == \
        chunk_path(corr_dir, target).read_bytes()
    print("  active-manifest verified leaf is immutable; supply otherwise open")

    print("\n== phase 4: premature switch over a not-fully-covered interval ==")
    # rebuild a half-prepared candidate to demonstrate a rejected decision
    c._request("POST", "/manifests/cancel", b"{}")
    cand_id = c._request(
        "POST", "/manifests",
        json.dumps({"root": corr["root"]}).encode())["report"]["manifest_id"]
    for p in all_proofs(corr_dir, corr)[:2]:  # front half only
        c.upload_proof(dict(p, manifest="candidate"))
    rep = c._request("POST", "/switch",
                     json.dumps({"lo": 0, "hi": n}).encode())["report"]
    assert not rep["switched"]
    print(f"  switch [0,{n}) rejected: failed_block={rep['failed_block']}, "
          f"anchor_reads={rep['anchor_reads']}/{budget}, "
          f"summary_reads={rep['summary_reads']}")
    assert c.snapshot()["active_manifest_id"] == active_id
    print("  original manifest remains active; no state was rewritten")
    must_fail(lambda: c._request(
        "POST", "/switch", json.dumps({"lo": 4, "hi": 2}).encode()),
        400, "inverted range")
    must_fail(lambda: c._request(
        "POST", "/switch", json.dumps({"lo": 0, "hi": n + 1}).encode()),
        400, "out-of-tree range")

    print("\n== phase 5: complete preparation and switch the full interval ==")
    for p in all_proofs(corr_dir, corr)[2:]:
        c.upload_proof(dict(p, manifest="candidate"))
    # bodies already on disk from phase 3; candidate coverage is recomputed
    # purely from anchors/digests - no body re-read, no chunk scan.
    pre = c.snapshot()
    print(f"  candidate verified leaves: {pre['candidate_verified_count']}/{n}")
    assert pre["candidate_verified_count"] == n
    rep = c._request("POST", "/switch",
                     json.dumps({"lo": 0, "hi": n}).encode())["report"]
    assert rep["switched"], rep
    print(f"  SWITCHED [0,{n}): anchor_reads={rep['anchor_reads']}/"
          f"{budget}, summary_reads={rep['summary_reads']}, "
          f"dyadic_blocks={rep['block_count']}, used_summary="
          f"{rep['used_summary']}")
    assert rep["anchor_reads"] <= budget
    snap = c.snapshot()
    assert snap["active_manifest_id"] == cand_id
    roles = {m["id"]: m["role"] for m in snap["manifests"]}
    assert roles[active_id] == "retired"

    print("\n== phase 6: post-switch download + late-proof rule ==")
    for idx in range(n):
        got = c.download(idx)
        want = chunk_path(corr_dir, idx).read_bytes()
        assert got == want, f"download mismatch at {idx} after switch"
    print(f"  all {n} downloads now byte-identical to the corrected volume")
    retired_id = next(
        m["id"] for m in snap["manifests"] if m["role"] == "retired")
    late = all_proofs(orig_dir, orig)[0]
    must_fail(
        lambda: c.upload_proof(dict(late, manifest=str(retired_id))),
        409, f"late proof on retired manifest #{retired_id}")
    # an unknown manifest id is a plain 400
    must_fail(lambda: c.upload_proof(dict(late, manifest="9999")),
              400, "proof for an unknown manifest id")

    print("\n== persisted counters ==")
    print(json.dumps(snap["counters"], indent=2))
    assert snap["counters"]["body_rereads_total"] == 0
    print("\nOK: correction-manifest workflow completed")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--url", default="http://127.0.0.1:8080")
    ap.add_argument("--orig", default="sample_data",
                    help="original sealed volume directory")
    ap.add_argument("--correction", default="sample_data_correction",
                    help="correction sealed volume directory")
    args = ap.parse_args()
    run(args.url, Path(args.orig), Path(args.correction))


if __name__ == "__main__":
    main()
