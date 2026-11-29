#!/usr/bin/env python3
"""Generate a small sealed log volume plus batch-able recovery samples.

Output (all under the chosen output directory, which is created empty):

    chunks/chunk_00000000.bin ...   log chunk bodies (the cold-store contents)
    root.txt                        original Merkle root (hex)
    tree.json                       every node digest, level by level
    proofs/proof_L<level>_<idx>.json
                                    one subtree proof per chosen subtree,
                                    each carrying its leaf span and digest
    batches/batch_00.json ...       planned upload batches that partition
                                    chunks and proofs into shippable units

The data is deterministic, so re-running produces byte-identical output.
Only the Python standard library is used.
"""

from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path

# Allow running straight from a checkout without installing anything.
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import merkle  # noqa: E402


def deterministic_chunk(index: int, size: int) -> bytes:
    # Deterministic, non-trivial content: a header followed by repeated blocks.
    header = f"cold-log-chunk {index:08d}\n".encode()
    block = merkle.leaf_digest(index.to_bytes(8, "little") + b"block-seed")
    out = bytearray(header)
    while len(out) < size:
        out += block
        block = merkle.node_digest(block, block)[:32]
    return bytes(out[:size])


def corrected_chunk(index: int, size: int) -> bytes:
    """Deterministic *correction* volume: same chunk count, different bytes.

    Chunks in the first half stay byte-identical to the original volume so a
    realistic demo can show shared, already-supplyable bodies; every chunk in
    the second half is rewritten, yielding a different sealed root.
    """
    original = deterministic_chunk(index, size)
    if index % 2 == 0:
        return original
    header = f"corrected-chunk {index:08d}\n".encode()
    block = merkle.leaf_digest(
        index.to_bytes(8, "little") + b"correction-seed-v2")
    out = bytearray(header)
    while len(out) < size:
        out += block
        block = merkle.node_digest(block, block)[:32]
    return bytes(out[:size])


def write_volume(out: Path, leaves_count: int, chunk_size: int,
                 subtree_level: int, batches: int,
                 chunk_fn) -> dict:
    """Build a complete sealed-volume sample under ``out`` (recreated)."""
    h = merkle.tree_height(leaves_count)
    if out.exists():
        shutil.rmtree(out)
    (out / "chunks").mkdir(parents=True)
    (out / "proofs").mkdir()
    (out / "batches").mkdir()

    # 1) chunks and leaf hashes
    leaves: list[bytes] = []
    for i in range(leaves_count):
        body = chunk_fn(i, chunk_size)
        (out / "chunks" / f"chunk_{i:08d}.bin").write_bytes(body)
        leaves.append(merkle.leaf_digest(body))

    # 2) full tree and root
    levels = merkle.build_levels(leaves)
    root = levels[-1][0]
    (out / "root.txt").write_text(root.hex() + "\n")
    (out / "tree.json").write_text(json.dumps(
        [[d.hex() for d in lev] for lev in levels], indent=2))

    # 3) one proof per subtree at the requested level
    proof_files: list[str] = []
    n_sub = 1 << (h - subtree_level)
    width = 1 << subtree_level
    for j in range(n_sub):
        lo = j * width
        payload = {
            "level": subtree_level,
            "index": j,
            "span": [lo, lo + width],
            "digest": levels[subtree_level][j].hex(),
            "path": build_proof(levels, subtree_level, j),
        }
        name = f"proof_L{subtree_level}_{j:04d}.json"
        (out / "proofs" / name).write_text(json.dumps(payload, indent=2))
        proof_files.append(name)

    # 4) batches: round-robin chunks and proofs so every batch is shippable on
    #    its own and any arrival order works.
    chunk_files = [f"chunks/chunk_{i:08d}.bin" for i in range(leaves_count)]
    batch_rows: list[dict] = [
        {"batch": b, "chunks": [], "proofs": []} for b in range(batches)
    ]
    for k, name in enumerate(chunk_files):
        idx = int(name.split("_")[-1].split(".")[0])
        batch_rows[k % batches]["chunks"].append({"index": idx, "file": name})
    for k, name in enumerate(proof_files):
        batch_rows[k % batches]["proofs"].append(f"proofs/{name}")
    for b in batch_rows:
        (out / "batches" / f"batch_{b['batch']:02d}.json").write_text(
            json.dumps(b, indent=2))

    manifest = {
        "leaf_count": leaves_count,
        "height": h,
        "chunk_size": chunk_size,
        "root": root.hex(),
        "subtree_level": subtree_level,
        "subtree_count": n_sub,
        "subtree_span": width,
        "batches": batches,
        "batch_files": [f"batches/batch_{b:02d}.json"
                        for b in range(batches)],
        "proof_files": [f"proofs/{n_}" for n_ in proof_files],
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2))
    return manifest


def build_proof(levels: list[list[bytes]], level: int, index: int) -> list[str]:
    """Sibling path from (level, index) up to the root, bottom-up."""
    path: list[str] = []
    idx = index
    for lev in range(level, len(levels) - 1):
        sibling_idx = idx ^ 1
        path.append(levels[lev][sibling_idx].hex())
        idx //= 2
    return path


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--leaves", type=int, default=16,
                    help="power-of-two chunk count (2..4096), default 16")
    ap.add_argument("--chunk-size", type=int, default=256)
    ap.add_argument("--subtree-level", type=int, default=2,
                    help="proofs are emitted for every node at this level")
    ap.add_argument("--batches", type=int, default=4,
                    help="number of batches to split the shipment into")
    ap.add_argument("--out", default="sample_data",
                    help="output directory (recreated from scratch)")
    ap.add_argument("--correction-out",
                    help="also write a correction volume (same chunk count, "
                         "different root) to this directory")
    args = ap.parse_args()

    if not merkle.is_power_of_two(args.leaves) or not (
        merkle.MIN_LEAVES <= args.leaves <= merkle.MAX_LEAVES
    ):
        raise SystemExit("leaves must be a power of two in [2, 4096]")
    h = merkle.tree_height(args.leaves)
    if not 0 <= args.subtree_level <= h:
        raise SystemExit(f"subtree-level must be in [0, {h}]")
    if not 1 <= args.batches <= args.leaves:
        raise SystemExit("batches must be in [1, leaves]")

    out = Path(args.out)
    manifest = write_volume(
        out, args.leaves, args.chunk_size, args.subtree_level,
        args.batches, deterministic_chunk)
    print(json.dumps(manifest, indent=2))
    print(f"\nsample volume written to {out}/")

    if args.correction_out:
        corr = Path(args.correction_out)
        manifest2 = write_volume(
            corr, args.leaves, args.chunk_size, args.subtree_level,
            args.batches, corrected_chunk)
        assert manifest2["leaf_count"] == manifest["leaf_count"]
        assert manifest2["root"] != manifest["root"], \
            "correction root must differ from the original root"
        print(json.dumps(manifest2, indent=2))
        print(f"\ncorrection volume written to {corr}/ "
              f"(same {manifest2['leaf_count']} chunks, new root)")


if __name__ == "__main__":
    main()
