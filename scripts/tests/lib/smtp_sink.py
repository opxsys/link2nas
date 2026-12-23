"""Local SMTP sink for test instances: accepts every message and delivers none.

Usage: smtp_sink.py <port> [bind-address] [--print]

Messages are discarded, unless --print writes their decoded text to stdout (the
browser scenarios read the magic link there). Bound to 127.0.0.1 by default.
"""
import email
import socketserver
import sys

PRINT = "--print" in sys.argv


def show(lines):
    for part in email.message_from_string("\n".join(lines)).walk():
        if not part.is_multipart():
            print(part.get_payload(decode=True).decode("utf-8", "replace"), flush=True)


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        send = lambda line: (self.wfile.write((line + "\r\n").encode()), self.wfile.flush())
        send("220 sink")
        data = None
        for raw in self.rfile:
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            if data is not None:
                if line == ".":
                    if PRINT:
                        show(data)
                    data = None
                    send("250 ok")
                else:
                    data.append(line[1:] if line.startswith("..") else line)
                continue
            verb = line.split(" ", 1)[0].upper()
            if verb in ("EHLO", "HELO"):
                send("250-sink")
                send("250 AUTH PLAIN LOGIN")
            elif verb == "AUTH":
                send("235 ok")
            elif verb == "DATA":
                data = []
                send("354 go")
            elif verb == "QUIT":
                send("221 bye")
                return
            else:
                send("250 ok")


args = [a for a in sys.argv[1:] if a != "--print"]
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer((args[1] if len(args) > 1 else "127.0.0.1", int(args[0])), Handler).serve_forever()
