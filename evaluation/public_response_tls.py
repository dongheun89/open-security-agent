"""Exercise the HTTPS observer over real loopback TLS with a disposable test CA."""
import json
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from open_security_agent.public_response import observe


class Handler(BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.server.requests.append((self.command, self.path, self.headers["Host"]))
        self.send_response(302)
        self.send_header("Location", "https://outside.example/private")
        self.send_header("Set-Cookie", "tenant=private; HttpOnly; Secure")
        self.end_headers()

    def log_message(self, *args):
        pass


def main():
    with tempfile.TemporaryDirectory() as tmp:
        cert, key = (str(Path(tmp) / name) for name in ("cert.pem", "key.pem"))
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=pilot.example", "-addext", "subjectAltName=DNS:pilot.example",
                        "-keyout", key, "-out", cert], check=True, capture_output=True)
        trusted = ssl.create_default_context(cafile=cert)
        server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_tls.minimum_version = ssl.TLSVersion.TLSv1_2
        server_tls.load_cert_chain(cert, key)
        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            server.requests = []
            server.socket = server_tls.wrap_socket(server.socket, server_side=True)
            server.timeout = 5
            thread = threading.Thread(target=server.handle_request, daemon=True)
            thread.start()
            original = socket.socket.connect

            def dial(sock, address):
                assert address == ("1.1.1.1", 443)
                return original(sock, server.server_address)

            with patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443))]), \
                 patch.object(socket.socket, "connect", dial), patch("ssl.create_default_context", return_value=trusted):
                result = observe("pilot.example")
            thread.join(timeout=6)
            assert server.requests == [("HEAD", "/", "pilot.example")]
            assert result["redirect"] == "outside-scope" and result["followed_redirect"] is False
            assert "private" not in json.dumps(result)
            print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
