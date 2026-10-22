#!/usr/bin/env python3
"""Serve AI Red Team Guardian reports on localhost."""
import http.server
import os
import sys

port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
directory = sys.argv[2] if len(sys.argv) > 2 else "/tmp/airtg_demo4"

os.chdir(directory)

class Handler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print(f"[{self.address_string()}] {fmt % args}")

print(f"Serving {directory} on http://0.0.0.0:{port}")
with http.server.HTTPServer(("0.0.0.0", port), Handler) as server:
    server.serve_forever()
