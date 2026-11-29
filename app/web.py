"""Flask recovery page.

Routes
------
GET  /                 status page
POST /init             seal root + chunk count (form or JSON)
POST /chunks           upload one log chunk: multipart fields index, body
POST /proofs           upload a subtree path proof: level, index, digest,
                       path, optional manifest (id | active | candidate)
POST /manifests        register a correction manifest (new root, same count)
POST /manifests/cancel abandon the correction manifest
POST /switch           switch over a continuous leaf interval [lo, hi)
GET  /download/<int>   download a chunk iff verified under the active manifest
POST /reset            wipe all state (operator / tests)

Every mutating route answers JSON when called with ``Accept: application/json``
or an ``X-Requested-With`` header, and otherwise redirects back with a flash.
"""

from __future__ import annotations

import os
from pathlib import Path

from flask import (
    Flask, Response, flash, jsonify, redirect, render_template,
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
            manifest_ref = payload.get("manifest", "active")
            report = store.upload_proof(
                level, index, digest, path, manifest_ref=manifest_ref)
        except VerifiedError as exc:  # retired manifest / protected data
            return fail(exc, status=409)
        except (RecoveryError, KeyError, TypeError, ValueError) as exc:
            return fail(exc if isinstance(exc, RecoveryError)
                        else RecoveryError(f"bad input: {exc}"))
        if wants_json():
            return jsonify({"ok": True, "report": report})
        lo, hi = report["span"]
        where = f"manifest #{report['manifest_id']} ({report['role']})"
        if report["status"] == PROOF_INVALID:
            flash(f"proof rejected for {where} range [{lo},{hi}): "
                  "does not fold to that manifest root", "error")
        else:
            flash(
                f"proof accepted for {where} range [{lo},{hi}): "
                f"{report['status']}",
                "ok" if report["status"] == "verified" else "info",
            )
        return redirect(url_for("index"))

    @app.post("/manifests")
    def register_candidate():
        try:
            payload = request.get_json(silent=True) or request.form
            root_hex = str(payload["root"]).strip()
            report = store.register_candidate(root_hex)
        except (RecoveryError, KeyError, TypeError, ValueError) as exc:
            return fail(exc if isinstance(exc, RecoveryError)
                        else RecoveryError(f"bad input: {exc}"))
        msg = (f"correction manifest #{report['manifest_id']} registered "
               f"({report['leaf_count']} chunks, root "
               f"{report['root'][:16]}…); supply continues on the active manifest")
        if wants_json():
            return jsonify({"ok": True, "report": report, "message": msg,
                            "snapshot": store.snapshot()})
        flash(msg, "info")
        return redirect(url_for("index"))

    @app.post("/manifests/cancel")
    def cancel_candidate():
        try:
            report = store.cancel_candidate()
        except RecoveryError as exc:
            return fail(exc, status=409)
        msg = f"correction manifest #{report['cancelled_manifest_id']} cancelled"
        if wants_json():
            return jsonify({"ok": True, "report": report, "message": msg,
                            "snapshot": store.snapshot()})
        flash(msg, "info")
        return redirect(url_for("index"))

    @app.post("/switch")
    def switch_manifest():
        try:
            payload = request.get_json(silent=True) or request.form
            lo = int(payload["lo"])
            hi = int(payload["hi"])
            report = store.switch_manifest(lo, hi)
        except (RecoveryError, KeyError, TypeError, ValueError) as exc:
            return fail(exc if isinstance(exc, RecoveryError)
                        else RecoveryError(f"bad input: {exc}"))
        rng = f"[{report['range'][0]}, {report['range'][1]})"
        reads = (f"anchor reads {report['anchor_reads']}/"
                 f"{report['budget']} + summary reads "
                 f"{report['summary_reads']}")
        if report["switched"]:
            msg = (f"SWITCHED to manifest #{report['active_manifest_id']} "
                   f"over {rng}: {reads}")
        else:
            extra = (f", block {report['failed_block']} not verified under the "
                     "correction manifest" if report["failed_block"] else "")
            msg = (f"switch rejected for {rng}: keeping the original manifest"
                   f" ({reads}{extra})")
        if wants_json():
            return jsonify({"ok": True, "report": report, "message": msg,
                            "snapshot": store.snapshot()})
        flash(msg, "ok" if report["switched"] else "error")
        return redirect(url_for("index"))

    @app.get("/download/<int:leaf_idx>")
    def download(leaf_idx: int):
        try:
            store.open_verified_body(leaf_idx)  # gates on the active manifest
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
