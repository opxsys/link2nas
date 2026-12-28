"""Simulated Real-Debrid API for the user guide screenshots. Fictional data only.

Usage: python fake_debrid.py <port>
A key starting with "invalid" is refused, so error cases can be reproduced.
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NAME = "demo-linux-12.5-amd64.iso"
SIZE = 3_951_034_368
TORRENT = {
    "id": "DEMO0001",
    "filename": NAME,
    "hash": "0123456789abcdef0123456789abcdef01234567",
    "bytes": SIZE,
    "progress": 100,
    "status": "downloaded",
    "files": [{"id": 1, "path": f"/{NAME}", "bytes": SIZE, "selected": 1}],
    "links": ["https://hoster.example.test/d/DEMO0001"],
}
LINK = {
    "id": "DEMOLINK1",
    "filename": NAME,
    "filesize": SIZE,
    "download": f"https://download.example.test/d/DEMO0001/{NAME}",
}


class Handler(BaseHTTPRequestHandler):
    def _reply(self, status, payload=None):
        body = b"" if payload is None else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, method):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        if self.headers.get("Authorization", "").startswith("Bearer invalid"):
            return self._reply(401, {"error": "bad_token", "error_code": 8})

        path = self.path.split("?")[0].removeprefix("/rest/1.0")
        if method == "GET" and path == "/user":
            return self._reply(200, {"username": "demo", "type": "premium"})
        if method == "POST" and path == "/torrents/addMagnet":
            return self._reply(201, {"id": TORRENT["id"], "uri": ""})
        if method == "GET" and path.startswith("/torrents/info/"):
            return self._reply(200, TORRENT)
        if method == "POST" and path.startswith("/torrents/selectFiles/"):
            return self._reply(204)
        if method == "POST" and path == "/unrestrict/link":
            return self._reply(200, LINK)
        if method == "DELETE":
            return self._reply(204)
        return self._reply(404, {"error": "unknown_resource", "error_code": 7})

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_DELETE(self):
        self._handle("DELETE")


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
