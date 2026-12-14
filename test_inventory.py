import json
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from urllib.error import HTTPError, URLError
from inventory import Controller, parse_snapshot

def payload(expiry, *assets):
    return json.dumps({"schema":1, "expires_at":expiry, "assets":assets}).encode()

class InventoryTest(unittest.TestCase):
    def test_schema_and_expiry_fail_closed(self):
        self.assertEqual(parse_snapshot(payload(101), "router", 100)["assets"], {})
        with self.assertRaises(ValueError):
            parse_snapshot(payload(100), "router", 100)
        row = {"id":"one","reachable":True,"operations":["repair"]}
        with self.assertRaises(ValueError):
            parse_snapshot(payload(101,row,row), "router", 100)
        with self.assertRaises(ValueError):
            Controller("http://localhost/inventory","router","test")

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL required for TLS fixture")
    def test_https_authenticated_inventory_changes_without_redirects(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = Path(tmp)/"cert", Path(tmp)/"key"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                            "-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost",
                            "-keyout",str(key),"-out",str(cert)], check=True, capture_output=True)
            class API(BaseHTTPRequestHandler):
                def log_message(self, *args):
                    pass
                def do_GET(self):
                    if self.path == "/redirect":
                        self.send_response(302)
                        self.send_header("Location","/inventory")
                        self.end_headers()
                        return
                    if self.headers.get("Authorization") != "Bearer test-token":
                        self.send_error(401)
                        return
                    data = payload(int(time.time()) + 60,
                                   {"id":"managed","reachable":True,"operations":list(self.server.grants)},
                                   {"id":"guest","reachable":True,"operations":[]})
                    self.send_response(200)
                    self.send_header("Content-Type","application/json")
                    self.end_headers()
                    self.wfile.write(data)
            server = ThreadingHTTPServer(("127.0.0.1", 0), API)
            server.grants = ["observe", "repair"]
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert,key)
            server.socket = ctx.wrap_socket(server.socket,server_side=True)
            runner = threading.Thread(target=server.serve_forever,daemon=True)
            runner.start()
            try:
                url = f"https://localhost:{server.server_port}"
                controller = Controller(url+"/inventory","router-admin","test-token",cafile=cert)
                first = controller.snapshot()["assets"]
                self.assertEqual(first["managed"]["operations"],["observe","repair"])
                self.assertEqual(first["guest"]["status"],"no_current_grant")
                server.grants = []
                self.assertEqual(controller.snapshot()["assets"]["managed"]["operations"],[])
                with self.assertRaises(HTTPError) as err:
                    Controller(url+"/redirect","router-admin","test-token",cafile=cert).snapshot()
                self.assertEqual(err.exception.code,302)
                with self.assertRaises(URLError):
                    Controller(url+"/inventory","router-admin","test-token").snapshot()
            finally:
                server.shutdown()
                server.server_close()
                runner.join()

if __name__ == "__main__":
    unittest.main()
