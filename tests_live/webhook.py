# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""A receiver for the live tests: https on this machine only, with a certificate of its own."""

import hashlib
import hmac
import json
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

SECRET = "live-test-" * 4


class Receiver:
    def __init__(self, folder: Path) -> None:
        self.certificate, key = folder / "receiver.pem", folder / "receiver.key"
        subprocess.run(
            [
                *("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2"),
                *("-keyout", str(key), "-out", str(self.certificate)),
                *("-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"),
                *("-addext", "keyUsage=critical,digitalSignature,keyCertSign"),
            ],
            check=True,
            capture_output=True,
        )
        self.documents: list[dict[str, Any]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers["Content-Length"]))
                fields = dict(
                    part.split("=", 1) for part in self.headers["X-Prohori-Signature"].split(",")
                )
                signed = f"{fields['t']}.".encode() + body
                expected = hmac.new(SECRET.encode(), signed, hashlib.sha256).hexdigest()
                good = hmac.compare_digest(expected, fields["v1"])
                if good:
                    outer.documents.append(json.loads(body))
                self.send_response(204 if good else 403)
                self.end_headers()

            def log_message(self, *_args: object) -> None:
                """Say nothing."""

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(self.certificate, key)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def settings(self) -> str:
        """What goes into ``notify.env``."""
        return (
            f"PROHORI_NOTIFY_WEBHOOK_URL=https://localhost:{self.server.server_port}/hook\n"
            f"PROHORI_NOTIFY_WEBHOOK_SECRET={SECRET}\n"
            f"PROHORI_NOTIFY_CA_FILE={self.certificate}\n"
            "PROHORI_NOTIFY_LABEL=live test\n"
        )

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
