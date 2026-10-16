"""
apps/clean-app/app.py - Minimal, secure reference microservice.
Demonstrates clean supply chain practices: up-to-date dependencies, non-root user,
and zero hardcoded secrets.
"""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import sys

PORT = int(os.environ.get("PORT", "8080"))


class HealthCheckHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path in ("/", "/healthz", "/readyz"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            response = {
                "status": "healthy",
                "service": "clean-app",
                "version": "1.0.0",
                "user_id": os.getuid() if hasattr(os, "getuid") else "n/a",
            }
            self.wfile.write(json.dumps(response).encode("utf-8"))
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        sys.stdout.write(f"[{self.log_date_time_string()}] {format % args}\n")


def run():
    server_address = ("", PORT)
    httpd = HTTPServer(server_address, HealthCheckHandler)
    print(f"Starting clean-app HTTP server on port {PORT}...")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        print("Server stopped.")


if __name__ == "__main__":
    run()
