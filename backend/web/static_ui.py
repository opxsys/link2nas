"""Serves the built interface: precompressed files, and what a browser may keep.

Files under assets/ carry a hash of their content in their name, so they never
change: a browser may keep them for good. Everything else, index.html first, is
checked again each time, so an update is seen at the next load. API responses
belong to one account and are not stored anywhere.
"""

import hashlib
import mimetypes
import os

from flask import Flask, Response, abort, redirect, request, send_file
from werkzeug.security import safe_join

ASSETS = "assets/"
IMMUTABLE = "public, max-age=31536000, immutable"
REVALIDATE = "no-cache"
PRIVATE = "private, no-store"
# Preferred first. The build writes these next to the text files.
ENCODINGS = (("br", ".br"), ("gzip", ".gz"))
NOT_BUILT = "Next UI is not built yet. Run: cd frontend-next && npm install && npm run build"


def register_static_ui(app: Flask, dist: str) -> None:
    def variant_of(path: str) -> tuple[str, str | None]:
        for encoding, suffix in ENCODINGS:
            if request.accept_encodings.quality(encoding) > 0 and os.path.isfile(path + suffix):
                return path + suffix, encoding
        return path, None

    def send(path: str, immutable: bool) -> Response:
        chosen, encoding = variant_of(path)
        mimetype = mimetypes.guess_type(path)[0] or "application/octet-stream"
        if immutable:
            response = send_file(chosen, mimetype=mimetype, conditional=True)
        else:
            # Tagged by content: a rebuilt image may give a new file the same
            # size and date as the old one.
            with open(chosen, "rb") as handle:
                content = handle.read()
            response = Response(content, mimetype=mimetype)
            response.set_etag(hashlib.sha256(content).hexdigest()[:32])
            response.make_conditional(request)
        if encoding:
            response.headers["Content-Encoding"] = encoding
        response.vary.add("Accept-Encoding")
        response.headers["Cache-Control"] = IMMUTABLE if immutable else REVALIDATE
        return response

    def serve(subpath: str):
        if not os.path.isdir(dist):
            return NOT_BUILT, 503, {"Content-Type": "text/plain"}
        path = safe_join(dist, subpath)
        if path and os.path.isfile(path):
            return send(path, immutable=subpath.startswith(ASSETS))
        # A file of an earlier build must not be answered with the page.
        if subpath.startswith(ASSETS):
            abort(Response("Not found", 404, {"Cache-Control": PRIVATE}, mimetype="text/plain"))
        return send(os.path.join(dist, "index.html"), immutable=False)

    @app.get("/")
    def serve_root():
        return serve("index.html")

    @app.get("/<path:subpath>")
    def serve_next_spa(subpath: str):
        return serve(subpath)

    # 301 redirects for any bookmark/link still using the old /next prefix.
    @app.get("/next")
    @app.get("/next/")
    def redirect_next_root():
        return redirect("/", 301)

    @app.get("/next/<path:subpath>")
    def redirect_next_subpath(subpath: str):
        return redirect(f"/{subpath}", 301)

    @app.after_request
    def keep_api_private(response: Response) -> Response:
        if "/api/" in request.path:
            response.headers.setdefault("Cache-Control", PRIVATE)
        return response
