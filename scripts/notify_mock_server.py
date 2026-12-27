#!/usr/bin/env python3
"""Local mock server for notification/issue smoke tests (stdlib only, no secrets logged)."""
import argparse
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.requests = []
        self.github_issues = []
        self.gitlab_issues = []
        self.flaky_count = 0
        self.github_next = 1
        self.gitlab_next = 1

    def record(self, method, path, payload, extra=None):
        entry = {"method": method, "path": urlsplit(path).path, "payload": payload}
        if extra:
            entry.update(extra)
        with self.lock:
            self.requests.append(entry)


STATE = State()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "artex-notify-mock"

    def log_message(self, fmt, *args):
        return

    def _read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > 2 * 1024 * 1024:
            return None
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {"_raw": raw.decode("utf-8", "replace")[:4096]}

    def _send(self, status, body, content_type="application/json"):
        data = json.dumps(body, ensure_ascii=False).encode("utf-8") if not isinstance(body, (bytes, bytearray)) else bytes(body)
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def _path(self):
        return urlsplit(self.path).path

    def do_GET(self):
        path = self._path()
        if path == "/health":
            self._send(200, {"status": "ok"})
            return
        if path == "/admin/state":
            with STATE.lock:
                self._send(200, {
                    "requests": list(STATE.requests),
                    "github_issues": list(STATE.github_issues),
                    "gitlab_issues": list(STATE.gitlab_issues),
                    "flaky_count": STATE.flaky_count,
                })
            return
        if path.startswith("/github/repos/"):
            parts = [p for p in path.split("/") if p]
            if len(parts) == 5 and parts[1] == "repos" and parts[4] == "issues":
                with STATE.lock:
                    issues = [dict(item) for item in STATE.github_issues]
                STATE.record("GET", self.path, None, {"auth_present": bool(self.headers.get("Authorization"))})
                self._send(200, issues)
                return
            if len(parts) == 6 and parts[1] == "repos" and parts[4] == "issues":
                number = parts[5]
                with STATE.lock:
                    issue = next((dict(item) for item in STATE.github_issues if str(item["number"]) == number), None)
                STATE.record("GET", self.path, None, {"auth_present": bool(self.headers.get("Authorization"))})
                self._send(200 if issue else 404, issue or {"error": "not found"})
                return
        if path.startswith("/gitlab/projects/"):
            parts = [p for p in path.split("/") if p]
            if len(parts) == 4 and parts[1] == "projects" and parts[3] == "issues":
                with STATE.lock:
                    issues = [dict(item) for item in STATE.gitlab_issues]
                STATE.record("GET", self.path, None, {"token_present": bool(self.headers.get("PRIVATE-TOKEN"))})
                self._send(200, issues)
                return
            if len(parts) == 5 and parts[1] == "projects" and parts[3] == "issues":
                iid = parts[4]
                with STATE.lock:
                    issue = next((dict(item) for item in STATE.gitlab_issues if str(item["iid"]) == iid), None)
                STATE.record("GET", self.path, None, {"token_present": bool(self.headers.get("PRIVATE-TOKEN"))})
                self._send(200 if issue else 404, issue or {"error": "not found"})
                return
        self._send(404, {"error": "not found"})

    def do_POST(self):
        path = self._path()
        payload = self._read_json()
        if path.startswith("/admin/github/") and path.endswith("/close"):
            number = path.split("/")[3]
            with STATE.lock:
                issue = next((item for item in STATE.github_issues if str(item["number"]) == number), None)
                if issue:
                    issue["state"] = "closed"
                result = dict(issue) if issue else None
            self._send(200 if result else 404, result or {"error": "not found"})
            return
        if path.startswith("/admin/gitlab/") and path.endswith("/close"):
            iid = path.split("/")[3]
            with STATE.lock:
                issue = next((item for item in STATE.gitlab_issues if str(item["iid"]) == iid), None)
                if issue:
                    issue["state"] = "closed"
                result = dict(issue) if issue else None
            self._send(200 if result else 404, result or {"error": "not found"})
            return
        if path == "/flaky":
            with STATE.lock:
                STATE.flaky_count += 1
                attempt = STATE.flaky_count
            STATE.record("POST", self.path, payload, {"auth_present": bool(self.headers.get("X-Artex-Signature")), "attempt": attempt})
            if attempt == 1:
                self._send(500, {"error": "temporary failure"})
            else:
                self._send(200, {"status": "ok"})
            return
        if path == "/hook" or path.startswith("/hook/") or path in ("/slack", "/teams"):
            STATE.record("POST", self.path, payload, {"auth_present": bool(self.headers.get("X-Artex-Signature"))})
            if path == "/slack":
                self._send(200, b"ok", "text/plain")
            elif path == "/teams":
                self._send(200, {"status": "ok"})
            else:
                self._send(200, {"status": "ok"})
            return
        if path.startswith("/github/repos/"):
            parts = [p for p in path.split("/") if p]
            if len(parts) == 5 and parts[1] == "repos" and parts[4] == "issues" and isinstance(payload, dict):
                auth_present = bool(self.headers.get("Authorization"))
                STATE.record("POST", self.path, payload, {"auth_present": auth_present})
                if not auth_present:
                    self._send(401, {"error": "auth required"})
                    return
                with STATE.lock:
                    number = STATE.github_next
                    STATE.github_next += 1
                    issue = {
                        "number": number, "id": number,
                        "title": payload.get("title", ""), "body": payload.get("body", ""),
                        "labels": payload.get("labels", []), "state": "open",
                        "html_url": f"https://github.example/{parts[2]}/{parts[3]}/issues/{number}",
                    }
                    STATE.github_issues.append(issue)
                    result = dict(issue)
                self._send(201, result)
                return
        if path.startswith("/gitlab/projects/"):
            parts = [p for p in path.split("/") if p]
            if len(parts) == 4 and parts[1] == "projects" and parts[3] == "issues" and isinstance(payload, dict):
                token_present = bool(self.headers.get("PRIVATE-TOKEN"))
                STATE.record("POST", self.path, payload, {"token_present": token_present})
                if not token_present:
                    self._send(401, {"error": "token required"})
                    return
                with STATE.lock:
                    iid = STATE.gitlab_next
                    STATE.gitlab_next += 1
                    issue = {
                        "iid": iid, "title": payload.get("title", ""),
                        "description": payload.get("description", ""), "labels": payload.get("labels", ""),
                        "state": "opened", "web_url": f"https://gitlab.example/{parts[2]}/-/issues/{iid}",
                    }
                    STATE.gitlab_issues.append(issue)
                    result = dict(issue)
                self._send(201, result)
                return
        self._send(404, {"error": "not found"})

    def do_PATCH(self):
        path = self._path()
        payload = self._read_json()
        if path.startswith("/github/repos/"):
            parts = [p for p in path.split("/") if p]
            if len(parts) == 6 and parts[1] == "repos" and parts[4] == "issues":
                number = parts[5]
                auth_present = bool(self.headers.get("Authorization"))
                STATE.record("PATCH", self.path, payload, {"auth_present": auth_present})
                if not auth_present:
                    self._send(401, {"error": "auth required"})
                    return
                with STATE.lock:
                    issue = next((item for item in STATE.github_issues if str(item["number"]) == number), None)
                    if not issue:
                        self._send(404, {"error": "not found"})
                        return
                    issue.update({"title": payload.get("title", issue["title"]), "body": payload.get("body", issue["body"]), "state": payload.get("state", issue["state"])})
                    if "labels" in payload:
                        issue["labels"] = payload["labels"]
                    result = dict(issue)
                self._send(200, result)
                return
        self._send(404, {"error": "not found"})

    def do_PUT(self):
        path = self._path()
        payload = self._read_json()
        if path.startswith("/gitlab/projects/"):
            parts = [p for p in path.split("/") if p]
            if len(parts) == 5 and parts[1] == "projects" and parts[3] == "issues":
                iid = parts[4]
                token_present = bool(self.headers.get("PRIVATE-TOKEN"))
                STATE.record("PUT", self.path, payload, {"token_present": token_present})
                if not token_present:
                    self._send(401, {"error": "token required"})
                    return
                with STATE.lock:
                    issue = next((item for item in STATE.gitlab_issues if str(item["iid"]) == iid), None)
                    if not issue:
                        self._send(404, {"error": "not found"})
                        return
                    issue.update({"title": payload.get("title", issue["title"]), "description": payload.get("description", issue["description"])})
                    if "labels" in payload:
                        issue["labels"] = payload["labels"]
                    event = payload.get("state_event")
                    if event == "close":
                        issue["state"] = "closed"
                    elif event == "reopen":
                        issue["state"] = "opened"
                    result = dict(issue)
                self._send(200, result)
                return
        self._send(404, {"error": "not found"})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=9999)
    parser.add_argument("--host", default="0.0.0.0")
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
