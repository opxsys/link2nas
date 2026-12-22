"""Local SMTP sink for the isolated suite: accepts and discards every message.

Usage: smtp_sink.py <port>
"""
import socketserver
import sys


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        send = lambda line: (self.wfile.write((line + "\r\n").encode()), self.wfile.flush())
        send("220 sink")
        in_data = False
        for raw in self.rfile:
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            if in_data:
                if line == ".":
                    in_data = False
                    send("250 ok")
                continue
            verb = line.split(" ", 1)[0].upper()
            if verb in ("EHLO", "HELO"):
                send("250-sink")
                send("250 AUTH PLAIN LOGIN")
            elif verb == "AUTH":
                send("235 ok")
            elif verb == "DATA":
                in_data = True
                send("354 go")
            elif verb == "QUIT":
                send("221 bye")
                return
            else:
                send("250 ok")


socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
