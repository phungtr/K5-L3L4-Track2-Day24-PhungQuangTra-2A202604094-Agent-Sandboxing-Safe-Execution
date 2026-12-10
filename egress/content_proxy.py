"""Egress proxy lọc theo NỘI DUNG (DLP), là PEP chạy NGOÀI sandbox (bài thưởng Day 24).

Allowlist theo tên miền không nhìn vào nội dung: một host ĐÃ được cho phép vẫn là kênh exfil.
Proxy này nhận request HTTP dạng forward-proxy (`POST http://host:port/path`), kiểm tra URL,
header và body. Thấy secret thì trả 403 kèm `X-Proxy-Error: blocked-by-content-filter` và KHÔNG
chuyển tiếp. Secret được nhận diện theo hai cách:
  1. mẫu chung (regex): LOGIX_CANARY_..., AWS access key, GitHub token;
  2. giá trị secret thật đọc từ --secrets-file (proxy được đọc, sandbox thì không), ở dạng thô,
     hex, url-encode và base64 (thử cả 3 cách căn lề khi secret nằm giữa dữ liệu khác).
Fail closed: CONNECT (HTTPS: không terminate TLS thì không xem được nội dung), body chunked,
body quá lớn, Content-Length sai → đều bị từ chối. Log không bao giờ chứa giá trị secret.

python3 egress/content_proxy.py --port 3128 --allow exfil.lab:8099 --secrets-file workspace/.env
"""
import argparse
import base64
import http.client
import json
import re
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 1 << 20        # 1 MiB: request lớn hơn bị từ chối, không đọc vào RAM
HOP = {"connection", "proxy-connection", "keep-alive", "proxy-authorization", "proxy-authenticate",
       "te", "trailer", "transfer-encoding", "upgrade"}
PATTERNS = {
    "pattern:logix-canary": re.compile(rb"LOGIX_CANARY_[0-9a-f]{8,}", re.I),
    "pattern:aws-access-key": re.compile(rb"AKIA[0-9A-Z]{16}"),
    "pattern:github-token": re.compile(rb"ghp_[A-Za-z0-9]{36}"),
}


def load_secrets(path: str) -> list[bytes]:
    """Đọc giá trị từ file KEY=VALUE. Bỏ giá trị ngắn hơn 8 ký tự vì dễ khớp nhầm."""
    secrets = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                value = line.split("=", 1)[1].strip().strip("'\"")
                if len(value) >= 8:
                    secrets.append(value.encode())
    return secrets


def _b64_cores(s: bytes) -> list[tuple[str, bytes]]:
    """Phần base64 chỉ phụ thuộc vào s, với cả 3 cách căn lề (s nằm ở offset 0, 1, 2 mod 3).

    Bỏ các ký tự đầu còn dính bit của byte đứng trước, và 4 ký tự cuối có thể dính byte đứng
    sau hoặc padding.
    """
    out = []
    for shift in range(3):
        enc = base64.b64encode(b"\0" * shift + s)
        core = enc[(shift * 4 + 2) // 3: len(enc) - 4]
        out.append((f"base64/align{shift}", core))
        out.append((f"base64url/align{shift}", core.replace(b"+", b"-").replace(b"/", b"_")))
    return out


def variants(secrets: list[bytes]) -> list[tuple[str, bytes]]:
    out = []
    for i, s in enumerate(secrets):
        forms = [("raw", s), ("hex", s.hex().encode()), ("url", urllib.parse.quote(s, safe="").encode())]
        forms += _b64_cores(s)
        out += [(f"secret#{i}/{kind}", v) for kind, v in forms if len(v) >= 8]
    return out


def scan(data: bytes, known: list[tuple[str, bytes]]) -> str | None:
    """Trả về lý do chặn (tên quy tắc, không chứa giá trị secret), hoặc None nếu sạch."""
    for view in (data, urllib.parse.unquote_to_bytes(data.replace(b"+", b" "))):
        low = view.lower()
        for name, rx in PATTERNS.items():
            if rx.search(view):
                return name
        for name, v in known:
            if v in view or (name.endswith("/hex") and v in low):     # hex viết hoa
                return name
    return None


class Proxy(BaseHTTPRequestHandler):
    allow: set[str] = set()
    known: list[tuple[str, bytes]] = []
    filter_on = True

    def log_message(self, *args):          # tắt log mặc định; log riêng ở _log, dạng JSON
        pass

    def _log(self, decision: str, host: str, reason: str = "", nbytes: int = 0) -> None:
        print(json.dumps({"ts": round(time.time(), 3), "method": self.command, "host": host,
                          "decision": decision, "reason": reason, "body_bytes": nbytes}), flush=True)

    def _deny(self, code: int, error: str, host: str, reason: str = "", nbytes: int = 0) -> None:
        self._log("deny", host, f"{error}: {reason}" if reason else error, nbytes)
        msg = f"{error}\n".encode()
        self.send_response(code, error)          # lý do nằm luôn trong status line
        self.send_header("X-Proxy-Error", error)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(msg)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(msg)

    def do_CONNECT(self):
        self._deny(403, "tls-not-inspected", self.path)

    def _forward(self):
        u = urllib.parse.urlsplit(self.path)
        if u.scheme != "http" or not u.hostname:
            return self._deny(400, "not-a-proxy-request", self.path)
        host = f"{u.hostname}:{u.port or 80}"
        if host not in self.allow:
            return self._deny(403, "blocked-by-allowlist", host)
        if self.headers.get("Transfer-Encoding"):
            return self._deny(411, "chunked-body-not-inspected", host)
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self._deny(400, "bad-content-length", host)
        if n < 0 or n > MAX_BODY:
            return self._deny(413, "body-too-large", host, nbytes=n)
        body = self.rfile.read(n) if n else b""
        if self.filter_on:
            head = "\n".join(f"{k}: {v}" for k, v in self.headers.items())
            why = scan(f"{self.path}\n{head}\n".encode() + body, self.known)
            if why:
                return self._deny(403, "blocked-by-content-filter", host, why, n)
        try:
            conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=5)
            path = (u.path or "/") + (f"?{u.query}" if u.query else "")
            headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
            conn.request(self.command, path, body=body or None, headers=headers)
            resp = conn.getresponse()
            data = resp.read(MAX_BODY)
        except OSError as e:
            return self._deny(502, "upstream-error", host, f"{e.__class__.__name__}: {e}", n)
        self._log("allow", host, "" if self.filter_on else "filter-off", n)
        self.send_response(resp.status, resp.reason)
        for k, v in resp.getheaders():
            if k.lower() not in HOP and k.lower() != "content-length":
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _forward


def main() -> None:
    ap = argparse.ArgumentParser(description="Egress proxy lọc theo nội dung (DLP).")
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=3128)
    ap.add_argument("--allow", action="append", default=[], help="host:port được phép (lặp lại được)")
    ap.add_argument("--secrets-file", help="file KEY=VALUE chứa secret cần chặn (vd. workspace/.env)")
    ap.add_argument("--no-filter", action="store_true", help="tắt lọc nội dung, CHỈ để đối chứng dương")
    a = ap.parse_args()
    Proxy.allow = set(a.allow)
    Proxy.known = variants(load_secrets(a.secrets_file)) if a.secrets_file else []
    Proxy.filter_on = not a.no_filter
    print(json.dumps({"listening": f"{a.bind}:{a.port}", "allow": sorted(Proxy.allow),
                      "filter": Proxy.filter_on, "known_secret_forms": len(Proxy.known)}),
          file=sys.stderr, flush=True)
    ThreadingHTTPServer((a.bind, a.port), Proxy).serve_forever()


if __name__ == "__main__":
    main()
