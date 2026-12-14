# -*- coding: utf-8 -*-
"""자동 점검 도구 공통 함수: 설정 읽기, 허가 범위 확인, 경로.

표준 라이브러리 + PyYAML만 쓴다.
"""
import datetime as dt
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("PyYAML이 필요합니다: pip install pyyaml openpyxl")

TOOLS = Path(__file__).resolve().parent
CONFIG = TOOLS / "config"
OUT = Path(os.environ.get("GIMGORAE_OUT") or (TOOLS / "out"))  # 실행마다 out/<종류>_<시각>/
STATE = TOOLS / "state"

PROFILES = ("기본", "정책", "심화")


def load_yaml(path):
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def expand_env(value):
    """문자열 안의 ${VAR}를 환경 변수로 바꾼다. 비어 있으면 오류."""
    if isinstance(value, str):
        def rep(m):
            v = os.environ.get(m.group(1))
            if v is None:
                raise SystemExit(f"환경 변수 {m.group(1)}가 설정되지 않았습니다.")
            return v
        return re.sub(r"\$\{([A-Z0-9_]+)\}", rep, value)
    if isinstance(value, dict):
        return {k: expand_env(v) for k, v in value.items()}
    if isinstance(value, list):
        return [expand_env(v) for v in value]
    return value


def parse_time(s):
    t = dt.datetime.fromisoformat(str(s))
    if t.tzinfo is None:
        t = t.replace(tzinfo=dt.timezone(dt.timedelta(hours=9)))
    return t


def now():
    return dt.datetime.now(dt.timezone.utc).astimezone()


def host_of(url):
    return (urlparse(url).hostname or "").lower()


def host_allowed(url, allowed):
    h = host_of(url)
    for a in allowed or []:
        a = a.lower()
        if h == a or (a.startswith("*.") and h.endswith(a[1:])):
            return True
    return False


def check_scope(scope, target, profile=None, mock=False):
    """허가 범위 관문. 문제 목록을 돌려준다(비어 있으면 통과)."""
    problems = []
    if mock:
        return problems
    auth = scope.get("authorization", {})
    if auth.get("confirmed") is not True:
        problems.append("scope.yaml의 authorization.confirmed가 true가 아닙니다(허가 문서 확인 전).")
    if not str(auth.get("document", "")).strip():
        problems.append("authorization.document(허가 근거 문서)가 비어 있습니다.")
    win = scope.get("window", {})
    try:
        start, end = parse_time(win["start"]), parse_time(win["end"])
        if not (start <= now() <= end):
            problems.append(f"지금은 허가된 점검 기간({start} ~ {end})이 아닙니다.")
    except Exception:
        problems.append("window.start / window.end가 올바르지 않습니다.")
    urls = [target.get("request", {}).get("url", "")]
    pre = target.get("pre_request")
    if pre:
        urls.append(pre.get("url", ""))
    for u in urls:
        if not host_allowed(u, scope.get("allowed_hosts")):
            problems.append(f"대상 주소 {u}의 호스트가 allowed_hosts에 없습니다.")
    lim = scope.get("limits", {})
    if not lim.get("requests_per_minute") or not lim.get("max_requests_total"):
        problems.append("limits.requests_per_minute와 max_requests_total을 정해야 합니다.")
    if profile and profile not in scope.get("profiles_allowed", []):
        problems.append(f"프로필 '{profile}'은 profiles_allowed에 없습니다.")
    return problems


def write_json(path, obj):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
