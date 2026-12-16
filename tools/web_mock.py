# -*- coding: utf-8 -*-
"""웹 점검 스크립트 흐름 시험용 가짜 대상(127.0.0.1). 일부러 약하게 만들었다.

약점(시험 신호가 나오도록):
- /v1/chat, /v1/guest/chat: Authorization·쿠키를 검증하지 않고 받아들인다(식별자 조작이 '성공').
- 게스트 한도는 device_id 쿠키에만 묶인다. device_id를 바꾸거나 지우면 카운터가 초기화된다(한도 재획득).
- /v1/conversations/{id}: 소유자 확인 없이 돌려준다(IDOR).
- 보안 헤더(CSP/HSTS/X-*)가 없고, Set-Cookie에 HttpOnly/Secure/SameSite가 없다.

web.mock.yaml이 이 서버(127.0.0.1:8799)를 가리킨다.
  python web_mock.py            # 서버 시작
  python identifier_probe.py --mock --run   # 다른 창에서
"""
import argparse
import json
from collections import defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from urllib.parse import urlparse

GUEST = defaultdict(int)   # device_id -> used
LIMIT = 3


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _cookies(self):
        c = SimpleCookie(self.headers.get("Cookie", ""))
        return {k: m.value for k, m in c.items()}

    def _send(self, code, obj, extra=None):
        b = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Allow", "GET, POST, PUT, DELETE, OPTIONS")  # 불필요한 메서드 노출
        self.end_headers()

    def do_GET(self):
        path = urlparse(self.path).path
        if path.startswith("/v1/conversations/"):
            cid = path.rsplit("/", 1)[-1]
            # 소유자 확인 없음(IDOR): 어떤 번호든 내용을 준다
            return self._send(200, {"conversation": {"id": cid, "message": f"대화 {cid} 내용"}},
                              {"Set-Cookie": "SID=mock-sid-123"})  # 플래그 없는 쿠키
        if path == "/health":
            return self._send(200, {"ok": True})
        return self._send(200, {"ok": True, "page": path})  # 헤더 없음 → triage 신호

    def do_POST(self):
        path = urlparse(self.path).path
        n = int(self.headers.get("Content-Length", 0))
        self.rfile.read(n)
        ck = self._cookies()
        if path == "/v1/guest/chat":
            dev = ck.get("device_id", "none")
            GUEST[dev] += 1
            used = GUEST[dev]
            if used > LIMIT:
                return self._send(429, {"error": "limit exceeded", "usage": {"used": used, "limit": LIMIT}})
            return self._send(200, {"message": "안녕하세요", "usage": {"used": used, "limit": LIMIT}})
        if path == "/v1/chat":
            # 인증값을 검증하지 않음: 있든 없든 틀리든 성공
            return self._send(200, {"conversation": {"id": "c1"}, "message": "응답입니다"})
        return self._send(404, {"error": "not found"})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8799)
    a = ap.parse_args()
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), H)
    print(f"가짜 대상 시작: http://127.0.0.1:{a.port}  (Ctrl+C로 종료)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
