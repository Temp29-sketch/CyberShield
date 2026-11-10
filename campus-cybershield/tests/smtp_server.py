"""A tiny in-process SMTP server for tests: real sockets, real smtplib, no internet.

Modes: "accept" (queue the message), "reject_rcpt" (550 on RCPT TO), "silent" (accept the TCP connection and never
speak, to provoke a client timeout). It supports neither STARTTLS nor AUTH, so tests use SMTP_USE_TLS=false.
"""
import socketserver
import threading


class _Handler(socketserver.StreamRequestHandler):
    def send(self, line):
        self.wfile.write((line + "\r\n").encode())
        self.wfile.flush()

    def handle(self):
        mode = self.server.mode
        if mode == "silent":
            self.server.stop_event.wait(5)
            return
        self.send("220 mini ESMTP ready")
        sender, rcpts = "", []
        while True:
            raw = self.rfile.readline()
            if not raw:
                return
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            cmd = line.upper()
            if cmd.startswith("EHLO") or cmd.startswith("HELO"):
                self.send("250-mini")
                self.send("250 8BITMIME")
            elif cmd.startswith("MAIL FROM"):
                sender = line
                self.send("250 ok")
            elif cmd.startswith("RCPT TO"):
                if mode == "reject_rcpt":
                    self.send("550 5.1.1 no such user here")
                else:
                    rcpts.append(line)
                    self.send("250 ok")
            elif cmd == "DATA":
                self.send("354 end with <CRLF>.<CRLF>")
                body = []
                while True:
                    part = self.rfile.readline().decode("utf-8", "replace")
                    if part in (".\r\n", ".\n", ""):
                        break
                    body.append(part)
                self.server.messages.append({"from": sender, "to": rcpts, "data": "".join(body)})
                self.send("250 queued")
            elif cmd == "QUIT":
                self.send("221 bye")
                return
            else:
                self.send("250 ok")


class MiniSMTP(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, mode="accept"):
        super().__init__(("127.0.0.1", 0), _Handler)
        self.mode, self.messages = mode, []
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)

    @property
    def port(self):
        return self.server_address[1]

    def start(self):
        self.thread.start()
        return self

    def stop(self):
        self.stop_event.set()
        self.shutdown()
        self.server_close()
