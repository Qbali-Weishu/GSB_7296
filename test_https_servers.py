#!/usr/bin/env python3
import http.server
import ssl
import threading
import os
import sys

CERTS_DIR = "/Volumes/Data/PROJECT/GSB/26_4_28/7296/certs"

SERVERS = [
    {"name": "normal", "port": 8443, "cert": "normal.crt", "key": "normal.key"},
    {"name": "expiring_soon", "port": 8444, "cert": "expiring_soon.crt", "key": "expiring_soon.key"},
    {"name": "expired", "port": 8445, "cert": "expired.crt", "key": "expired.key"},
    {"name": "very_soon", "port": 8446, "cert": "very_soon.crt", "key": "very_soon.key"},
]

class TestHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-type", "text/html")
        self.end_headers()
        server_name = getattr(self.server, 'server_name', 'unknown')
        self.wfile.write(f"<html><body><h1>Test Server: {server_name}</h1></body></html>".encode())
    
    def log_message(self, format, *args):
        pass

def start_https_server(server_config):
    certfile = os.path.join(CERTS_DIR, server_config["cert"])
    keyfile = os.path.join(CERTS_DIR, server_config["key"])
    
    if not os.path.exists(certfile) or not os.path.exists(keyfile):
        print(f"Error: Certificate files not found for {server_config['name']}")
        return None
    
    try:
        server = http.server.HTTPServer(('localhost', server_config["port"]), TestHandler)
        server.server_name = server_config["name"]
        
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=certfile, keyfile=keyfile)
        
        server.socket = context.wrap_socket(server.socket, server_side=True)
        
        print(f"✓ HTTPS server '{server_config['name']}' running on port {server_config['port']}")
        print(f"  - Certificate: {certfile}")
        
        server.serve_forever()
    except Exception as e:
        print(f"Error starting server {server_config['name']}: {e}")
        return None

def main():
    print("=" * 60)
    print("Starting HTTPS Test Servers...")
    print("=" * 60)
    print()
    
    threads = []
    for config in SERVERS:
        t = threading.Thread(target=start_https_server, args=(config,), daemon=True)
        threads.append(t)
        t.start()
    
    print()
    print("=" * 60)
    print("All servers started!")
    print("=" * 60)
    print()
    print("Test endpoints:")
    for config in SERVERS:
        print(f"  - localhost:{config['port']} ({config['name']})")
    print()
    print("Press Ctrl+C to stop all servers.")
    print()
    
    try:
        while True:
            import time
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping servers...")
        sys.exit(0)

if __name__ == "__main__":
    main()
