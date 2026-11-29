"""Domain-separated SHA-256 Merkle tree primitives.

Tree convention
---------------
* Level 0 is the leaf layer. A level-0 node with index ``j`` stores the digest
  of log chunk ``j``.
* A level-``k`` node covers ``2**k`` consecutive leaves; its index ``j`` ranges
  over ``0 .. 2**(h-k)-1`` where ``h`` is the tree height.
* Parent of ``(k, j)`` is ``(k+1, j//2)``; its sibling is ``(k, j ^ 1)``.
* Leaf hashing and internal-node hashing use different one-byte domain
  prefixes so a leaf digest can never be confused with an internal digest.

A subtree proof authenticates the digest of the node at
``(subtree_level, subtree_index)`` against the sealed root. The proof is the
list of sibling digests on the path from that node up to the root, ordered
bottom-up.
"""

from __future__ import annotations

import hashlib
import hmac

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
DIGEST_LEN = 32
MIN_LEAVES = 2
MAX_LEAVES = 4096


class MerkleError(ValueError):
    """Raised when tree parameters or a proof are structurally invalid."""


def is_power_of_two(n: int) -> bool:
    return isinstance(n, int) and n >= 1 and (n & (n - 1)) == 0


def tree_height(leaf_count: int) -> int:
    if not is_power_of_two(leaf_count):
        raise MerkleError("leaf_count must be a power of two")
    return leaf_count.bit_length() - 1


def leaf_digest(chunk: bytes) -> bytes:
    """Digest of one log chunk (a level-0 node value)."""
    return hashlib.sha256(LEAF_PREFIX + chunk).digest()


def node_digest(left: bytes, right: bytes) -> bytes:
    """Digest of an internal node from its two child digests."""
    if len(left) != DIGEST_LEN or len(right) != DIGEST_LEN:
        raise MerkleError("child digests must be 32 bytes")
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def build_levels(leaf_hashes: list[bytes]) -> list[list[bytes]]:
    """Build all tree levels. ``levels[0]`` is the leaf layer."""
    if not leaf_hashes or not is_power_of_two(len(leaf_hashes)):
        raise MerkleError("need a positive power-of-two number of leaves")
    levels = [list(leaf_hashes)]
    current = leaf_hashes
    while len(current) > 1:
        nxt = [
            node_digest(current[i], current[i + 1])
            for i in range(0, len(current), 2)
        ]
        levels.append(nxt)
        current = nxt
    return levels


def root_for_leaves(leaf_hashes: list[bytes]) -> bytes:
    return build_levels(leaf_hashes)[-1][0]


def subtree_span(leaf_count: int, level: int, index: int) -> tuple[int, int]:
    """Return the half-open leaf range ``[lo, hi)`` of a subtree node."""
    h = tree_height(leaf_count)
    if not 0 <= level <= h:
        raise MerkleError(f"level out of range: {level}")
    width = 1 << level
    max_index = 1 << (h - level)
    if not 0 <= index < max_index:
        raise MerkleError(f"index out of range at level {level}: {index}")
    lo = index * width
    return lo, lo + width


def compute_root_from_proof(
    subtree_level: int,
    subtree_index: int,
    subtree_digest: bytes,
    path: list[bytes],
    leaf_count: int,
) -> bytes:
    """Recompute the root by folding a subtree proof bottom-up."""
    h = tree_height(leaf_count)
    if not 0 <= subtree_level <= h:
        raise MerkleError("subtree_level out of range")
    max_index = 1 << (h - subtree_level)
    if not 0 <= subtree_index < max_index:
        raise MerkleError("subtree_index out of range")
    if len(path) != h - subtree_level:
        raise MerkleError(
            f"path length {len(path)} != required {h - subtree_level}"
        )
    if len(subtree_digest) != DIGEST_LEN:
        raise MerkleError("subtree digest must be 32 bytes")
    digest = subtree_digest
    level, index = subtree_level, subtree_index
    for sibling in path:
        if len(sibling) != DIGEST_LEN:
            raise MerkleError("path elements must be 32 bytes")
        if index % 2 == 0:
            digest = node_digest(digest, sibling)
        else:
            digest = node_digest(sibling, digest)
        level += 1
        index //= 2
    return digest


def verify_subtree_proof(
    leaf_count: int,
    subtree_level: int,
    subtree_index: int,
    subtree_digest: bytes,
    path: list[bytes],
    root: bytes,
) -> bool:
    """Return True iff the proof authenticates the subtree digest vs. root."""
    if len(root) != DIGEST_LEN:
        raise MerkleError("root must be 32 bytes")
    candidate = compute_root_from_proof(
        subtree_level, subtree_index, subtree_digest, path, leaf_count
    )
    return hmac.compare_digest(candidate, root)


def parse_hex_digest(text: str, what: str = "digest") -> bytes:
    """Parse a hex digest, accepting an optional 0x prefix."""
    t = text.strip().lower()
    if t.startswith("0x"):
        t = t[2:]
    try:
        raw = bytes.fromhex(t)
    except ValueError as exc:
        raise MerkleError(f"{what} is not valid hexadecimal") from exc
    if len(raw) != DIGEST_LEN:
        raise MerkleError(f"{what} must be 32 bytes (64 hex chars)")
    return raw


def parse_hex_path(value) -> list[bytes]:
    """Parse a proof path from a JSON list, a list of hex strings, or
    comma/whitespace separated hex text."""
    if isinstance(value, (list, tuple)):
        items = list(value)
        if not all(isinstance(x, str) for x in items):
            raise MerkleError("proof path must be a list of hex strings")
        return [parse_hex_digest(p, "path element") for p in items]
    t = str(value).strip()
    if not t:
        return []
    if t[0] == "[":
        import json

        try:
            items = json.loads(t)
        except json.JSONDecodeError as exc:
            raise MerkleError(f"proof path is not valid JSON: {exc}") from exc
        if not isinstance(items, list) or not all(isinstance(x, str) for x in items):
            raise MerkleError("proof path JSON must be a list of hex strings")
    else:
        items = [p for p in t.replace(",", " ").split() if p]
    return [parse_hex_digest(p, "path element") for p in items]
