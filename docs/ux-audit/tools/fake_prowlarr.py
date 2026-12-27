"""Fictional Prowlarr answering on 127.0.0.1:<port>, for the demo instance."""
import json
import random
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

INDEXERS = [{"id": i, "name": name, "enable": True, "protocol": "torrent"}
            for i, name in enumerate(("Archive Libre", "Distros Mirror", "Domaine Public FR"), 1)]
NAMES = ["debian-13.2.0-amd64-netinst.iso", "ubuntu-26.04-desktop-amd64.iso", "Big.Buck.Bunny.2008.2160p.WEB-DL.x265",
         "Sintel.2010.1080p.BluRay.x264", "Tears.of.Steel.2012.2160p", "archlinux-2026.12.01-x86_64.iso",
         "Fedora-Workstation-43-x86_64",
         "Cosmos.Laundromat.2015.First.Cycle.Open.Movie.Project.Extended.Restored.Edition.2160p.HDR",
         # A release name without a space, longer than any screen.
         "Une.compilation.de.films.du.domaine.public.restaurée.image.par.image.avec.commentaires."
         "sous-titres.multilingues.et.bonus.de.tournage.Volume.3.2160p.UHD.BluRay.REMUX.HDR10.DTS-HD.MA.7.1-ARCHIVE"]


def results(query: str) -> list[dict]:
    if "rien" in query:
        return []
    rnd = random.Random(query)
    return [{
        "guid": f"g{i}", "title": NAMES[i % len(NAMES)] + ("" if i < len(NAMES) else f".v{i}"),
        "indexer": INDEXERS[i % 3]["name"], "indexerId": i % 3 + 1, "size": rnd.randint(10**8, 6 * 10**10),
        "seeders": rnd.randint(0, 900), "leechers": rnd.randint(0, 80),
        "publishDate": f"2026-{rnd.randint(1, 12):02d}-{rnd.randint(1, 23):02d}T10:00:00Z",
        "categories": [{"id": 2000, "name": "Movies" if i % 2 else "PC/ISO"}], "protocol": "torrent",
        "magnetUrl": f"magnet:?xt=urn:btih:{rnd.getrandbits(160):040x}&dn=fictif",
    } for i in range(34)]


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlparse(self.path)
        if url.path.endswith("/system/status"):
            body = {"version": "2.3.0-fictif"}
        elif url.path.endswith("/indexer"):
            body = INDEXERS
        elif url.path.endswith("/search"):
            body = results(parse_qs(url.query).get("query", [""])[0])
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
