"""Flask recovery page.

Routes
------
GET  /                 status page
POST /init             seal root + chunk count (form or JSON)
POST /chunks           upload one log chunk: multipart fields index, body
POST /proofs           upload a subtree path proof: level, index, digest, path
GET  /download/<int>   download a chunk iff its subtree is verified
POST /reset            wipe all state (operator / tests)

Every mutating route answers JSON when called with ``Accept: application/json``
or an ``X-Requested-With`` header, and otherwise redirects back with a flash.
"""

from __future__ import annotations

import os
from pathlib import Path

from flask import (
    Flask, Response, abort, flash, jsonify, redirect, render_template,
    request, send_file, url_for,
)

from . import merkle
from .store import (
    BAD_STATUSES, PROOF_INVALID, RecoveryError, RecoveryStore, VerifiedError,
)

MAX_UPLOAD_BYTES = 64 * 1024 * 1024


def create_app(data_dir: str | os.PathLike | None = None) -> Flask:
    app = Flask(__name__)
    app.secret_key = os.environ.get("RECOVERY_SECRET", "cold-recovery-dev-secret")
    app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES
    store = RecoveryStore(data_dir or os.environ.get(
        "RECOVERY_DATA", "/data"
    ))
    app.extensions["recovery_store"] = store

    def wants_json() -> bool:
        return (
            request.is_json
            or request.headers.get("X-Requested-With") == "fetch"
            or bool(request.accept_mimetypes.accept_json
                    and not request.accept_mimetypes.accept_html)
        )

    def fail(exc: Exception, status: int = 400) -> Response:
        if wants_json():
            return jsonify({"ok": False, "error": str(exc)}), status
        flash(str(exc), "error")
        return redirect(url_for("index"))

    @app.get("/")
    def index():
        snap = store.snapshot()
        return render_template(
            "index.html", s=snap, bad_statuses=BAD_STATUSES,
            min_leaves=merkle.MIN_LEAVES, max_leaves=merkle.MAX_LEAVES,
        )

    @app.get("/snapshot")
    def snapshot():
        return jsonify(store.snapshot())

    @app.post("/init")
    def init_job():
        try:
            payload = request.get_json(silent=True) or request.form
            leaf_count = int(payload["leaf_count"])
            root_hex = str(payload["root"]).strip()
            store.initialize(leaf_count, root_hex)
            msg = f"job sealed: {leaf_count} chunks, root {root_hex[:16]}…"
        except (KeyError, TypeError, ValueError) as exc:
            return fail(exc if isinstance(exc, RecoveryError)
                        else RecoveryError(f"bad input: {exc}"))
        except RecoveryError as exc:
            return fail(exc)
        if wants_json():
            return jsonify({"ok": True, "message": msg,
                            "snapshot": store.snapshot()})
        flash(msg, "ok")
        return redirect(url_for("index"))

    @app.post("/chunks")
    def upload_chunk():
        try:
            if request.is_json:
                payload = request.get_json()
                leaf_idx = int(payload["index"])
                data = payload["body"]
                if isinstance(data, str):
                    data = data.encode("utf-8")
                if not isinstance(data, (bytes, bytearray)):
                    raise RecoveryError("body must be raw bytes or a string")
                data = bytes(data)
            else:
                f = request.files.get("body")
                if f is None:
                    raise RecoveryError("missing multipart file 'body'")
                leaf_idx = int(request.form["index"])
                data = f.read()
            report = store.upload_chunk(leaf_idx, data)
        except VerifiedError as exc:
            return fail(exc, status=409)
        except (RecoveryError, KeyError, TypeError, ValueError) as exc:
            return fail(exc if isinstance(exc, RecoveryError)
                        else RecoveryError(f"bad input: {exc}"))
        if wants_json():
            return jsonify({"ok": True, "report": report})
        flash(
            f"chunk {report['index']} stored; digest reads "
            f"{report['digest_reads']}/{report['budget']}, body re-reads 0"
            + (" (verified now)" if report["verified_now"] else ""),
            "ok" if report["verified_now"] else "info",
        )
        return redirect(url_for("index"))

    @app.post("/proofs")
    def upload_proof():
        try:
            payload = request.get_json(silent=True) or request.form
            level = int(payload["level"])
            index = int(payload["index"])
            digest = merkle.parse_hex_digest(payload["digest"], "subtree digest")
            path = merkle.parse_hex_path(payload.get("path", ""))
            report = store.upload_proof(level, index, digest, path)
        except VerifiedError as exc:  # proofs don't overwrite verified bodies
            return fail(exc, status=409)
        except (RecoveryError, KeyError, TypeError, ValueError) as exc:
            return fail(exc if isinstance(exc, RecoveryError)
                        else RecoveryError(f"bad input: {exc}"))
        if wants_json():
            return jsonify({"ok": True, "report": report})
        lo, hi = report["span"]
        if report["status"] == PROOF_INVALID:
            flash(f"proof rejected for range [{lo},{hi}): "
                  "does not fold to the sealed root", "error")
        else:
            flash(
                f"proof accepted for range [{lo},{hi}): {report['status']}",
                "ok" if report["status"] == "verified" else "info",
            )
        return redirect(url_for("index"))

    @app.get("/download/<int:leaf_idx>")
    def download(leaf_idx: int):
        try:
            data = store.open_verified_body(leaf_idx)
        except RecoveryError as exc:
            return fail(exc, status=403)
        return send_file(
            Path(store.body_path(leaf_idx)),
            mimetype="application/octet-stream",
            as_attachment=True,
            download_name=f"chunk_{leaf_idx:08d}.bin",
        )

    @app.post("/reset")
    def reset():
        store.reset()
        if wants_json():
            return jsonify({"ok": True, "snapshot": store.snapshot()})
        flash("all state wiped", "info")
        return redirect(url_for("index"))

    @app.get("/healthz")
    def healthz():
        return jsonify({"ok": True, "initialized": store.initialized})

    @app.errorhandler(413)
    def too_large(_):
        return fail(RecoveryError(
            f"upload exceeds {MAX_UPLOAD_BYTES // (1024 * 1024)} MiB limit"
        ), status=413)

    return app


if __name__ == "__main__":
    create_app().run(host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))
