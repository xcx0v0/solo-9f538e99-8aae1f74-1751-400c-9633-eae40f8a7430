#!/usr/bin/env python3
"""Drive the recovery page through a multi-batch sample shipment.

Two mandatory arrival orders are supported:

    bodies-first  : all chunk bodies first, proofs afterwards
    proofs-first  : all subtree proofs first, bodies afterwards

In both orders the final state must be identical: every chunk becomes
"verified" and every verified download returns byte-identical content.

A "mixed" order (round-robin batches as generated) and an optional tamper
demonstration are also provided.

Standard library only; talks plain HTTP via urllib.
"""

from __future__ import annotations

import argparse
import io
import json
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path


class Client:
    def __init__(self, base_url: str):
        self.base = base_url.rstrip("/")

    def _request(self, method: str, path: str,
                 data: bytes | None = None,
                 content_type: str = "application/json",
                 accept_json: bool = True) -> dict:
        headers = {"X-Requested-With": "fetch"}
        if accept_json:
            headers["Accept"] = "application/json"
        if data is not None:
            headers["Content-Type"] = content_type
        req = urllib.request.Request(
            self.base + path, data=data, headers=headers, method=method
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                body = resp.read()
                return json.loads(body) if body else {}
        except urllib.error.HTTPError as exc:
            payload = exc.read().decode("utf-8", "replace")
            try:
                detail = json.loads(payload)
            except json.JSONDecodeError:
                detail = {"error": payload}
            raise RuntimeError(
                f"{method} {path} -> HTTP {exc.code}: {detail}"
            ) from exc

    @staticmethod
    def _multipart(fields: list[tuple[str, str]],
                   files: list[tuple[str, str, bytes]]) -> tuple[bytes, str]:
        boundary = "----recoverysample" + uuid.uuid4().hex
        buf = io.BytesIO()
        for name, value in fields:
            buf.write(f"--{boundary}\r\n".encode())
            buf.write(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
                      .encode())
            buf.write(value.encode() + b"\r\n")
        for name, filename, content in files:
            buf.write(f"--{boundary}\r\n".encode())
            buf.write(
                f'Content-Disposition: form-data; name="{name}"; '
                f'filename="{filename}"\r\n'.encode())
            buf.write(b"Content-Type: application/octet-stream\r\n\r\n")
            buf.write(content + b"\r\n")
        buf.write(f"--{boundary}--\r\n".encode())
        return buf.getvalue(), f"multipart/form-data; boundary={boundary}"

    def reset(self) -> dict:
        return self._request("POST", "/reset", b"{}")

    def init(self, leaf_count: int, root: str) -> dict:
        return self._request("POST", "/init",
                             json.dumps({"leaf_count": leaf_count,
                                         "root": root}).encode())

    def upload_chunk(self, index: int, body: bytes) -> dict:
        data, ctype = self._multipart(
            [("index", str(index))],
            [("body", f"chunk_{index:08d}.bin", body)],
        )
        return self._request("POST", "/chunks", data, ctype)

    def upload_proof(self, proof: dict) -> dict:
        return self._request("POST", "/proofs", json.dumps(proof).encode())

    def snapshot(self) -> dict:
        return self._request("GET", "/snapshot", accept_json=True)

    def download(self, index: int) -> bytes:
        req = urllib.request.Request(
            self.base + f"/download/{index}",
            headers={"X-Requested-With": "fetch"},
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.read()


def run(base_url: str, sample_dir: Path, mode: str,
        tamper: bool) -> None:
    c = Client(base_url)
    manifest = json.loads((sample_dir / "manifest.json").read_text())
    n, h = manifest["leaf_count"], manifest["height"]
    root = manifest["root"]
    budget = 4 * h

    print(f"== reset + seal (n={n}, h={h}, budget 4h={budget}) ==")
    c.reset()
    c.init(n, root)

    batches = [
        json.loads((sample_dir / f"batches/batch_{b:02d}.json").read_text())
        for b in range(manifest["batches"])
    ]
    all_chunks = [(c_["index"], sample_dir / c_["file"])
                  for b in batches for c_ in b["chunks"]]
    all_proofs = [
        json.loads((sample_dir / p).read_text())
        for b in batches for p in b["proofs"]
    ]

    max_reads = 0

    def send_chunks() -> None:
        nonlocal max_reads
        for idx, path in all_chunks:
            body = path.read_bytes()
            if tamper and idx == 0:
                body = b"TAMPERED-" + body[9:]
            rep = c.upload_chunk(idx, body)["report"]
            max_reads = max(max_reads, rep["digest_reads"])
            flag = " VERIFIED" if rep["verified_now"] else ""
            print(f"  chunk {idx:3d}: reads={rep['digest_reads']:2d}/"
                  f"{budget} body_rereads={rep['body_rereads']}{flag}")
            assert rep["body_rereads"] == 0
            assert rep["digest_reads"] <= budget

    def send_proofs() -> None:
        for p in all_proofs:
            rep = c.upload_proof(p)["report"]
            lo, hi = rep["span"]
            print(f"  proof L{rep['level']}#{rep['index']} "
                  f"range=[{lo},{hi}) -> {rep['status']}")

    print(f"== order: {mode} (tamper={tamper}) ==")
    if mode == "bodies-first":
        send_chunks()
        send_proofs()
    elif mode == "proofs-first":
        send_proofs()
        send_chunks()
    elif mode == "mixed":
        for b in batches:
            for p_file in b["proofs"]:
                rep = c.upload_proof(
                    json.loads((sample_dir / p_file).read_text()))["report"]
                print(f"  proof L{rep['level']}#{rep['index']} -> "
                      f"{rep['status']}")
            for c_ in b["chunks"]:
                idx = c_["index"]
                body = (sample_dir / c_["file"]).read_bytes()
                if tamper and idx == 0:
                    body = b"TAMPERED-" + body[9:]
                rep = c.upload_chunk(idx, body)["report"]
                max_reads = max(max_reads, rep["digest_reads"])
                print(f"  chunk {idx:3d}: reads={rep['digest_reads']:2d}/"
                      f"{budget} verified={rep['verified_now']}")
    else:
        raise SystemExit(f"unknown mode {mode}")

    snap = c.snapshot()
    counts = snap["counts"]
    print("\n== final snapshot ==")
    print(json.dumps({
        "counts": counts,
        "counters": snap["counters"],
        "max_per_chunk_digest_reads": max_reads,
        "budget_4h": budget,
    }, indent=2))

    if tamper:
        assert counts["mismatch"] >= 1, "tampered range must be flagged"
        print("\n== tamper demonstration: mismatched range present; "
              "re-uploading good chunk 0 ==")
        good = (sample_dir / "chunks/chunk_00000000.bin").read_bytes()
        rep = c.upload_chunk(0, good)["report"]
        print("  repair report:", rep)
        snap = c.snapshot()
        counts = snap["counts"]

    assert counts["verified"] == n, (
        f"expected all {n} verified, got {counts}")
    assert counts["mismatch"] == 0 and counts["missing"] == 0

    print("\n== verify every download matches the sealed sample body ==")
    for idx, path in all_chunks:
        got = c.download(idx)
        assert got == path.read_bytes(), f"download mismatch at {idx}"
    print(f"  {n} downloads byte-identical; max digest reads per chunk "
          f"= {max_reads} <= {budget} (4h)")

    print("\n== verified chunk must reject overwrite ==")
    try:
        c.upload_chunk(0, b"should be rejected")
    except RuntimeError as exc:
        assert "HTTP 409" in str(exc)
        print("  rejected with HTTP 409 as expected")
    else:
        raise AssertionError("verified chunk was overwritten!")

    print(f"\nOK: mode={mode} tamper={tamper}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--url", default="http://127.0.0.1:8080")
    ap.add_argument("--sample", default="sample_data")
    ap.add_argument("--mode", choices=["bodies-first", "proofs-first",
                                       "mixed"], required=True)
    ap.add_argument("--tamper", action="store_true",
                    help="corrupt chunk 0 first, then repair it")
    args = ap.parse_args()
    run(args.url, Path(args.sample), args.mode, args.tamper)


if __name__ == "__main__":
    main()
