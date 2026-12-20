"""Network helpers: one HTTP session, JSON fetches that never raise, rate limits,
and the public-address checks that keep the probe away from internal hosts."""

import ipaddress
import socket
import threading
import time

import requests

UA = "RE-Toolkit-Intel/1.0 (+threat assessment)"
TIMEOUT = 12

_local = threading.local()


def session():
    """One requests.Session per thread (Session is not thread safe)."""
    s = getattr(_local, "s", None)
    if s is None:
        s = requests.Session()
        s.headers["User-Agent"] = UA
        _local.s = s
    return s


class SourceError(Exception):
    pass


def get_json(url, *, headers=None, params=None, method="GET", data=None, json_body=None, timeout=TIMEOUT,
             not_found_ok=True):
    """Fetch JSON. Returns (data, error). 404 -> ({}, None) when not_found_ok."""
    try:
        r = session().request(method, url, headers=headers, params=params, data=data, json=json_body,
                              timeout=timeout, allow_redirects=True)
    except requests.RequestException as e:
        return None, f"lỗi kết nối: {type(e).__name__}"
    if r.status_code == 404 and not_found_ok:
        return {}, None
    if r.status_code == 429:
        return None, "vượt giới hạn truy vấn (HTTP 429)"
    if r.status_code in (401, 403):
        return None, f"API key không hợp lệ hoặc bị từ chối (HTTP {r.status_code})"
    if r.status_code >= 400:
        return None, f"HTTP {r.status_code}"
    try:
        return r.json(), None
    except ValueError:
        return None, "phản hồi không phải JSON"


class RateLimiter:
    """At most `per_minute` calls in any 60 s window, shared by all threads."""

    def __init__(self, per_minute):
        self.per_minute = max(1, int(per_minute))
        self.calls = []
        self.lock = threading.Lock()

    def wait(self, deadline=None):
        while True:
            with self.lock:
                now = time.monotonic()
                self.calls = [t for t in self.calls if now - t < 60]
                if len(self.calls) < self.per_minute:
                    self.calls.append(now)
                    return True
                sleep = 60 - (now - self.calls[0]) + 0.05
            if deadline and time.monotonic() + sleep > deadline:
                return False
            time.sleep(min(sleep, 5))


def is_public_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return a.is_global and not a.is_multicast


def ip_note(ip):
    """Short Vietnamese label for a non-public address, '' for a public one."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "không phải IP"
    if a.is_loopback:
        return "loopback"
    if a.is_private:
        return "IP nội bộ (RFC1918/ULA)"
    if a.is_link_local:
        return "link-local"
    if a.is_multicast:
        return "multicast"
    if a.is_reserved or a.is_unspecified:
        return "dải dự phòng"
    if not a.is_global:
        return "không định tuyến công khai"
    return ""


def resolves_public_only(host):
    """True when every address the host resolves to is public (blocks SSRF to
    the internal Docker network, e.g. redis)."""
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError, OSError):
        return False
    addrs = {i[4][0] for i in infos}
    return bool(addrs) and all(is_public_ip(a) for a in addrs)
