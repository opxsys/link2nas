"""Simulated Prowlarr for the user guide captures, answering on 127.0.0.1:<port>.

Every result is invented and uses public-domain or open titles.
"""
import json
import sys
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

INDEXERS = [{"id": i, "name": name, "enable": True, "protocol": "torrent"}
            for i, name in enumerate(("Open Archive", "Linux Mirrors", "Public Domain"), 1)]
# title, indexer, size in bytes, seeders, leechers, publication day
RESULTS = [
    ("debian-13.2.0-amd64-netinst.iso", 2, 843_055_104, 412, 9, "2026-11-15"),
    ("debian-13.2.0-amd64-DVD-1.iso", 2, 3_992_977_408, 188, 14, "2026-11-15"),
    ("debian-live-13.2.0-amd64-gnome.iso", 2, 3_221_225_472, 97, 6, "2026-11-16"),
    ("debian-13.1.0-arm64-netinst.iso", 1, 586_153_984, 41, 2, "2026-09-07"),
    ("debian-12.12.0-amd64-netinst.iso", 2, 702_545_920, 33, 1, "2026-09-06"),
    ("debian-handbook-2026-edition.pdf", 3, 18_874_368, 12, 0, "2026-06-02"),
]


def results() -> list[dict]:
    return [{
        "guid": f"guide-{n}", "title": title, "indexer": INDEXERS[indexer - 1]["name"], "indexerId": indexer,
        "size": size, "seeders": seeders, "leechers": leechers, "publishDate": f"{day}T10:00:00Z",
        "categories": [{"id": 4000, "name": "PC/ISO"}], "protocol": "torrent",
        "magnetUrl": f"magnet:?xt=urn:btih:{uuid.uuid5(uuid.NAMESPACE_URL, title).hex}00000000&dn={title}",
    } for n, (title, indexer, size, seeders, leechers, day) in enumerate(RESULTS)]


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlparse(self.path).path
        if path.endswith("/system/status"):
            body = {"version": "2.3.0"}
        elif path.endswith("/indexer"):
            body = INDEXERS
        elif path.endswith("/search"):
            body = results()
        else:
            self.send_response(404)
            self.end_headers()
            return
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
