#!/usr/bin/env python3
"""OmegaNexus Proxy Checker — local, self-contained proxy grading.

Runs entirely on the buyer's machine with the Python 3 standard library
only. No API keys, no creator-run service. The only network calls are:

  * direct TCP/TLS connections to each proxy being checked;
  * through each proxy, to two well-known public test endpoints:
      - http://httpbin.org/headers   (anonymity: what headers leak)
      - https://api.ipify.org        (exit IP, over a CONNECT/SOCKS tunnel
                                      with TLS certificate verification)
  * optionally (--geo), a direct lookup of the exit IP on ip-api.com's
    free endpoint for country/ASN. Off by default; failures are ignored.
  * one direct call to https://api.ipify.org to learn your own public IP,
    so "transparent" proxies (which forward your real IP) can be spotted.
    Skip with --no-my-ip.

Usage:
    python3 check_proxies.py 203.0.113.10:8080 socks5://198.51.100.23:1080
    python3 check_proxies.py --file proxies.txt --json
    python3 check_proxies.py --file proxies.txt --geo --timeout 6

Input format: ip:port or scheme://ip:port with scheme http, https or
socks5. Bare ip:port is treated as an HTTP proxy. Optional user:pass@
credentials are supported for http/https/socks5. Private, loopback,
link-local, multicast and reserved addresses are refused.

Grades: A (best) to F (dead or dangerous), always with reasons.
A grade is a snapshot — free proxies churn and can die within the hour.
"""

import argparse
import base64
import concurrent.futures
import ipaddress
import json
import socket
import ssl
import struct
import sys
import time
import urllib.request

HTTPBIN_HOST = "httpbin.org"
IPIFY_HOST = "api.ipify.org"
USER_AGENT = "OmegaNexus-Proxy-Checker/2.0 (+local script)"


# ---------------------------------------------------------------- parsing

class Proxy:
    def __init__(self, raw):
        self.raw = raw.strip()
        self.scheme = "http"
        self.username = None
        self.password = None
        self.host = None
        self.port = None
        self.error = None
        self._parse()

    def _parse(self):
        s = self.raw
        if "://" in s:
            scheme, s = s.split("://", 1)
            self.scheme = scheme.lower()
            if self.scheme not in ("http", "https", "socks5"):
                self.error = f"unsupported scheme '{scheme}' (use http, https or socks5)"
                return
        if "@" in s:
            creds, s = s.rsplit("@", 1)
            if ":" in creds:
                self.username, self.password = creds.split(":", 1)
            else:
                self.username = creds
        s = s.strip().rstrip("/")
        if ":" not in s:
            self.error = "expected ip:port or scheme://ip:port"
            return
        host, _, port = s.rpartition(":")
        self.host = host.strip("[]")
        try:
            self.port = int(port)
            if not 1 <= self.port <= 65535:
                raise ValueError
        except ValueError:
            self.error = f"invalid port '{port}'"
            return
        # Refuse non-public literal IPs outright.
        try:
            ip = ipaddress.ip_address(self.host)
            if not ip.is_global:
                self.error = "refused: private/loopback/reserved address"
        except ValueError:
            pass  # hostname; resolved and checked at connect time

    @property
    def label(self):
        return f"{self.scheme}://{self.host}:{self.port}"


def resolve_public(host):
    """Resolve host, refusing if every answer is non-public. Returns IP."""
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    for info in infos:
        ip = info[4][0]
        try:
            if ipaddress.ip_address(ip).is_global:
                return ip
        except ValueError:
            continue
    raise OSError(f"{host} resolves only to private/reserved addresses — refused")


# ---------------------------------------------------------------- helpers

def recv_until(sock, marker=b"\r\n\r\n", limit=65536):
    data = b""
    while marker not in data and len(data) < limit:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


def recv_all(sock, limit=262144):
    data = b""
    while len(data) < limit:
        try:
            chunk = sock.recv(4096)
        except (socket.timeout, ssl.SSLError):
            break
        if not chunk:
            break
        data += chunk
    return data


def parse_http_response(data):
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1", "replace").split("\r\n")
    status = None
    if lines:
        parts = lines[0].split(" ", 2)
        if len(parts) >= 2 and parts[1].isdigit():
            status = int(parts[1])
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    # De-chunk if needed (httpbin/ipify usually send Content-Length).
    if headers.get("transfer-encoding", "").lower() == "chunked":
        out, rest = b"", body
        while rest:
            size_line, _, rest = rest.partition(b"\r\n")
            try:
                size = int(size_line.strip(), 16)
            except ValueError:
                break
            if size == 0:
                break
            out += rest[:size]
            rest = rest[size + 2:]
        body = out
    return status, headers, body


def proxy_auth_header(proxy):
    if proxy.username is None:
        return ""
    token = base64.b64encode(
        f"{proxy.username}:{proxy.password or ''}".encode()).decode()
    return f"Proxy-Authorization: Basic {token}\r\n"


def connect_tcp(proxy, timeout):
    ip = resolve_public(proxy.host)
    start = time.monotonic()
    sock = socket.create_connection((ip, proxy.port), timeout=timeout)
    latency_ms = int((time.monotonic() - start) * 1000)
    sock.settimeout(timeout)
    return sock, latency_ms


def maybe_tls_to_proxy(proxy, sock):
    """https:// proxies expect TLS to the proxy itself first."""
    if proxy.scheme != "https":
        return sock
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # proxy certs are usually self-signed
    return ctx.wrap_socket(sock, server_hostname=proxy.host)


# ---------------------------------------------------------------- checks

def check_http_anonymity(proxy, timeout, my_ip):
    """GET http://httpbin.org/headers through an HTTP(S) proxy."""
    sock, _ = connect_tcp(proxy, timeout)
    try:
        sock = maybe_tls_to_proxy(proxy, sock)
        req = (
            f"GET http://{HTTPBIN_HOST}/headers HTTP/1.1\r\n"
            f"Host: {HTTPBIN_HOST}\r\n"
            f"User-Agent: {USER_AGENT}\r\n"
            f"{proxy_auth_header(proxy)}"
            "Connection: close\r\n\r\n"
        )
        sock.sendall(req.encode())
        status, _headers, body = parse_http_response(recv_all(sock))
    finally:
        sock.close()
    if status != 200:
        return {"ok": False, "detail": f"httpbin via proxy returned HTTP {status}"}
    try:
        seen = json.loads(body.decode("utf-8", "replace")).get("headers", {})
    except (ValueError, AttributeError):
        return {"ok": False, "detail": "unparseable response via proxy (content may be tampered)"}
    seen_l = {k.lower(): v for k, v in seen.items()}
    leak_headers = [h for h in ("x-forwarded-for", "forwarded", "via",
                                "x-real-ip", "proxy-connection") if h in seen_l]
    forwarded = seen_l.get("x-forwarded-for", "") + " " + seen_l.get("forwarded", "")
    if my_ip and my_ip in forwarded:
        anonymity = "transparent"
    elif leak_headers:
        anonymity = "anonymous"
    else:
        anonymity = "elite"
    return {"ok": True, "anonymity": anonymity, "leak_headers": leak_headers}


def tls_exit_ip(sock, timeout):
    """TLS (verified) to api.ipify.org over an open tunnel; return exit IP.

    Raises ssl.SSLCertVerificationError if the certificate does not verify
    — the classic sign of TLS interception by the proxy.
    """
    ctx = ssl.create_default_context()
    tls = ctx.wrap_socket(sock, server_hostname=IPIFY_HOST)
    try:
        tls.settimeout(timeout)
        tls.sendall((
            f"GET / HTTP/1.1\r\nHost: {IPIFY_HOST}\r\n"
            f"User-Agent: {USER_AGENT}\r\nConnection: close\r\n\r\n"
        ).encode())
        status, _h, body = parse_http_response(recv_all(tls))
        text = body.decode("utf-8", "replace").strip()
        if status == 200:
            try:
                ipaddress.ip_address(text)
                return text
            except ValueError:
                pass
        raise OSError(f"exit-IP endpoint returned HTTP {status}: {text[:60]!r}")
    finally:
        tls.close()


def check_connect_tunnel(proxy, timeout):
    """HTTPS CONNECT through an HTTP(S) proxy, then verified TLS + exit IP."""
    sock, _ = connect_tcp(proxy, timeout)
    try:
        sock = maybe_tls_to_proxy(proxy, sock)
        req = (
            f"CONNECT {IPIFY_HOST}:443 HTTP/1.1\r\n"
            f"Host: {IPIFY_HOST}:443\r\n"
            f"{proxy_auth_header(proxy)}"
            "Proxy-Connection: keep-alive\r\n\r\n"
        )
        sock.sendall(req.encode())
        head = recv_until(sock)
        status, _h, _b = parse_http_response(head)
        if status != 200:
            raise OSError(f"CONNECT refused (HTTP {status})")
        return tls_exit_ip(sock, timeout)
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        raise


def check_socks5(proxy, timeout):
    """SOCKS5 handshake + CONNECT to api.ipify.org:443, verified TLS, exit IP."""
    sock, _ = connect_tcp(proxy, timeout)
    try:
        methods = b"\x00\x02" if proxy.username is not None else b"\x00"
        sock.sendall(b"\x05" + bytes([len(methods)]) + methods)
        resp = sock.recv(2)
        if len(resp) != 2 or resp[0] != 5:
            raise OSError("not a SOCKS5 proxy (bad greeting reply)")
        if resp[1] == 2:  # username/password auth
            user = (proxy.username or "").encode()
            pw = (proxy.password or "").encode()
            sock.sendall(b"\x01" + bytes([len(user)]) + user
                         + bytes([len(pw)]) + pw)
            auth = sock.recv(2)
            if len(auth) != 2 or auth[1] != 0:
                raise OSError("SOCKS5 username/password rejected")
        elif resp[1] != 0:
            raise OSError(f"SOCKS5 auth method {resp[1]} not supported")
        host_b = IPIFY_HOST.encode()
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b
                     + struct.pack(">H", 443))
        head = sock.recv(4)
        if len(head) != 4 or head[0] != 5:
            raise OSError("bad SOCKS5 connect reply")
        if head[1] != 0:
            raise OSError(f"SOCKS5 connect failed (reply code {head[1]})")
        atyp = head[3]
        if atyp == 1:
            sock.recv(4 + 2)
        elif atyp == 3:
            n = sock.recv(1)[0]
            sock.recv(n + 2)
        elif atyp == 4:
            sock.recv(16 + 2)
        return tls_exit_ip(sock, timeout)
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        raise


def geo_lookup(exit_ip, timeout):
    """Optional country/ASN for the exit IP via ip-api.com free endpoint."""
    url = f"http://ip-api.com/json/{exit_ip}?fields=status,country,isp,as,proxy,hosting"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))
    if data.get("status") != "success":
        return None
    return {
        "country": data.get("country"),
        "isp": data.get("isp"),
        "asn": data.get("as"),
        "flagged_proxy": data.get("proxy"),
        "hosting": data.get("hosting"),
    }


def get_my_ip(timeout):
    try:
        req = urllib.request.Request(f"https://{IPIFY_HOST}",
                                     headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode().strip()
    except Exception:
        return None


# ---------------------------------------------------------------- grading

def grade(result):
    reasons = []
    if result.get("error"):
        return "F", [result["error"]]
    if not result["alive"]:
        return "F", ["dead: TCP connect failed"]
    score = 100
    if result.get("tls_interception"):
        return "F", ["TLS certificate did not verify through this proxy — "
                     "possible interception. Do not use."]
    if not result.get("https_tunnel") and not result.get("anonymity"):
        return "F", ["port answers but it does not behave like a working "
                     "proxy (anonymity and HTTPS tunnel checks both failed)"]
    if result.get("https_tunnel"):
        reasons.append("HTTPS tunnel works, TLS certificate verified")
    else:
        score -= 35
        reasons.append("no working HTTPS tunnel (CONNECT/SOCKS to :443 failed)")
    if result.get("exit_ip"):
        reasons.append(f"exit IP {result['exit_ip']}")
    else:
        score -= 15
        reasons.append("exit IP not confirmed")
    anon = result.get("anonymity")
    if anon == "elite":
        reasons.append("elite: no proxy headers leaked")
    elif anon == "anonymous":
        score -= 10
        reasons.append("anonymous: proxy reveals itself but not your IP")
    elif anon == "transparent":
        score -= 35
        reasons.append("transparent: forwards your real IP — no anonymity")
    elif result["scheme"] == "socks5":
        reasons.append("anonymity headers n/a for SOCKS5")
    else:
        score -= 10
        reasons.append("anonymity not confirmed")
    latency = result.get("latency_ms") or 0
    if latency > 2000:
        score -= 15
        reasons.append(f"slow: {latency} ms connect")
    elif latency > 800:
        score -= 5
        reasons.append(f"latency {latency} ms")
    else:
        reasons.append(f"fast: {latency} ms connect")
    geo = result.get("geo") or {}
    if geo.get("flagged_proxy"):
        score -= 10
        reasons.append("exit IP is flagged as a known proxy/VPN")
    letter = ("A" if score >= 90 else "B" if score >= 75 else
              "C" if score >= 55 else "D" if score >= 35 else "F")
    return letter, reasons


def check_one(proxy, timeout, my_ip, want_geo):
    result = {
        "proxy": proxy.label if not proxy.error else proxy.raw,
        "scheme": proxy.scheme,
        "alive": False,
        "latency_ms": None,
        "anonymity": None,
        "https_tunnel": False,
        "tls_verified": False,
        "tls_interception": False,
        "exit_ip": None,
        "geo": None,
        "error": proxy.error,
    }
    if proxy.error:
        result["grade"], result["reasons"] = grade(result)
        return result
    try:
        sock, latency = connect_tcp(proxy, timeout)
        sock.close()
        result["alive"] = True
        result["latency_ms"] = latency
    except Exception as exc:
        result["error"] = f"connect failed: {exc}"
        result["grade"], result["reasons"] = grade(result)
        return result

    if proxy.scheme in ("http", "https"):
        try:
            anon = check_http_anonymity(proxy, timeout, my_ip)
            if anon["ok"]:
                result["anonymity"] = anon["anonymity"]
                result["leak_headers"] = anon["leak_headers"]
            else:
                result["anonymity_detail"] = anon["detail"]
        except Exception as exc:
            result["anonymity_detail"] = f"anonymity check failed: {exc}"
        try:
            result["exit_ip"] = check_connect_tunnel(proxy, timeout)
            result["https_tunnel"] = True
            result["tls_verified"] = True
        except ssl.SSLCertVerificationError as exc:
            result["https_tunnel"] = True
            result["tls_interception"] = True
            result["tls_detail"] = str(exc)
        except Exception as exc:
            result["tunnel_detail"] = str(exc)
    else:  # socks5
        try:
            result["exit_ip"] = check_socks5(proxy, timeout)
            result["https_tunnel"] = True
            result["tls_verified"] = True
        except ssl.SSLCertVerificationError as exc:
            result["https_tunnel"] = True
            result["tls_interception"] = True
            result["tls_detail"] = str(exc)
        except Exception as exc:
            result["tunnel_detail"] = str(exc)

    if want_geo and result["exit_ip"]:
        try:
            result["geo"] = geo_lookup(result["exit_ip"], timeout)
        except Exception:
            result["geo"] = None  # optional; never fail the check for geo

    result["grade"], result["reasons"] = grade(result)
    return result


# ---------------------------------------------------------------- main

def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Grade proxies locally: alive/dead, latency, anonymity, "
                    "HTTPS tunnel + TLS verification, exit IP. "
                    "Standard library only; no API keys.")
    parser.add_argument("proxies", nargs="*",
                        help="proxies as ip:port or scheme://ip:port "
                             "(http, https, socks5)")
    parser.add_argument("--file", help="text file with one proxy per line "
                                       "(# comments allowed)")
    parser.add_argument("--json", action="store_true",
                        help="output JSON instead of a table")
    parser.add_argument("--timeout", type=float, default=8.0,
                        help="per-check timeout in seconds (default 8)")
    parser.add_argument("--workers", type=int, default=20,
                        help="concurrent checks (default 20)")
    parser.add_argument("--geo", action="store_true",
                        help="look up exit-IP country/ASN via ip-api.com "
                             "(free endpoint, direct call, optional)")
    parser.add_argument("--no-my-ip", action="store_true",
                        help="skip learning your own public IP "
                             "(transparent-proxy detection will be weaker)")
    args = parser.parse_args(argv)

    raw_list = list(args.proxies)
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#"):
                    raw_list.append(line.split()[0])
    # Dedupe, keep order.
    seen, unique = set(), []
    for raw in raw_list:
        if raw not in seen:
            seen.add(raw)
            unique.append(raw)
    if not unique:
        parser.error("give at least one proxy, or --file with a list")

    my_ip = None if args.no_my_ip else get_my_ip(args.timeout)
    proxies = [Proxy(r) for r in unique]
    with concurrent.futures.ThreadPoolExecutor(
            max_workers=max(1, args.workers)) as pool:
        results = list(pool.map(
            lambda p: check_one(p, args.timeout, my_ip, args.geo), proxies))

    if args.json:
        print(json.dumps({"checked_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                          "your_ip": my_ip, "results": results}, indent=2))
        return 0

    print(f"{'PROXY':<38} {'GRADE':<6} {'ALIVE':<6} {'MS':<7} "
          f"{'ANON':<12} {'HTTPS':<6} EXIT IP")
    for r in results:
        print(f"{r['proxy']:<38} {r['grade']:<6} "
              f"{'yes' if r['alive'] else 'no':<6} "
              f"{str(r['latency_ms'] if r['latency_ms'] is not None else '-'):<7} "
              f"{(r['anonymity'] or '-'):<12} "
              f"{'yes' if r['https_tunnel'] and r['tls_verified'] else 'no':<6} "
              f"{r['exit_ip'] or '-'}")
        for reason in r["reasons"]:
            print(f"    - {reason}")
        if r.get("geo"):
            g = r["geo"]
            print(f"    - geo: {g.get('country')} / {g.get('asn')} / {g.get('isp')}")
    alive = sum(1 for r in results if r["alive"])
    print(f"\n{alive}/{len(results)} alive. Grades are a snapshot — "
          "free proxies churn; re-check before relying on one. "
          "Never route logins or banking through an untrusted proxy.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
