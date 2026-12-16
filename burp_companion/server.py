"""burp-companion: extra MCP tools for Burp Suite Community edition.

Fills gaps the official Burp MCP server leaves on Community:
  - send_parallel        -> race condition / idempotency testing
  - compare_responses    -> Comparer-style diff of live requests
  - diff_text            -> diff two responses already captured (e.g. from proxy history)
  - websocket_exchange   -> send WebSocket messages (shows up in Burp WS history)
  - collect_tokens       -> Sequencer-style token sampling + analysis
  - analyze_tokens       -> analyse tokens you already have
  - tls_check            -> TLS protocol / certificate / HSTS review
  - scan_client_code     -> secrets, source maps, risky client-side patterns in JS
  - callback_*           -> simple HTTP callback listener (Collaborator substitute)

All HTTP/WebSocket traffic goes through the Burp proxy (BURP_PROXY, default
http://127.0.0.1:8080) so it is recorded in Burp. Every target must match
scope.json -- requests to anything else are refused.
"""

from __future__ import annotations

import asyncio
import collections
import difflib
import fnmatch
import http.server
import json
import math
import os
import re
import secrets
import socket
import ssl
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlparse

import httpx
import websocket
from mcp.server.mcpserver import MCPServer

ROOT = Path(__file__).resolve().parent.parent
SCOPE_FILE = Path(os.environ.get("BURP_COMPANION_SCOPE", ROOT / "scope.json"))
BURP_PROXY = os.environ.get("BURP_PROXY", "http://127.0.0.1:8080")

MAX_PARALLEL = 30
MAX_TOKEN_SAMPLES = 200
MAX_SCRIPTS = 40
SNIPPET = 300

mcp = MCPServer("burp-companion")


# --------------------------------------------------------------------------- scope

def _load_scope() -> list[str]:
    try:
        data = json.loads(SCOPE_FILE.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    return [h.strip().lower() for h in data.get("allowed_hosts", []) if h.strip()]


def _check_host(host: str) -> None:
    host = (host or "").lower().strip("[]")
    allowed = _load_scope()
    if not allowed:
        raise ValueError(
            f"Scope is empty. Add authorized hosts to {SCOPE_FILE} "
            '(e.g. {"allowed_hosts": ["app.example.com", "*.example.com"]}).'
        )
    if not any(fnmatch.fnmatch(host, pat) for pat in allowed):
        raise ValueError(f"Host '{host}' is not in scope ({SCOPE_FILE}). Refusing.")


def _check_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https", "ws", "wss"):
        raise ValueError(f"Unsupported scheme in {url!r}")
    _check_host(parsed.hostname or "")


# --------------------------------------------------------------------------- helpers

def _client(**kw) -> httpx.Client:
    # verify=False: TLS is terminated by Burp locally (its CA is not in Python's store).
    return httpx.Client(proxy=BURP_PROXY, verify=False, timeout=30, follow_redirects=False, **kw)


def _async_client(**kw) -> httpx.AsyncClient:
    return httpx.AsyncClient(proxy=BURP_PROXY, verify=False, timeout=30, follow_redirects=False, **kw)


def _summary(resp: httpx.Response, elapsed_ms: float) -> dict:
    text = resp.text
    return {
        "status": resp.status_code,
        "length": len(resp.content),
        "elapsed_ms": round(elapsed_ms, 1),
        "headers": dict(resp.headers),
        "body_snippet": text[:SNIPPET],
    }


def _mask(value: str) -> str:
    if len(value) <= 10:
        return value[:2] + "***"
    return f"{value[:4]}…{value[-4:]} (len {len(value)})"


def _text_diff(a: str, b: str, label_a: str, label_b: str, max_lines: int = 120) -> dict:
    ratio = difflib.SequenceMatcher(None, a, b).ratio() if (len(a) + len(b)) < 400_000 else None
    diff = list(
        difflib.unified_diff(a.splitlines(), b.splitlines(), label_a, label_b, lineterm="", n=1)
    )
    return {
        "identical": a == b,
        "similarity": round(ratio, 4) if ratio is not None else "skipped (too large)",
        "length_a": len(a),
        "length_b": len(b),
        "diff": "\n".join(diff[:max_lines]) + ("\n… (truncated)" if len(diff) > max_lines else ""),
    }


# --------------------------------------------------------------------------- race / parallel

@mcp.tool()
async def send_parallel(
    url: str,
    method: str = "POST",
    headers: dict[str, str] | None = None,
    body: str = "",
    count: int = 10,
    bodies: list[str] | None = None,
) -> dict:
    """Send the same request (or a list of bodies) concurrently through Burp to test
    race conditions, duplicate transactions and idempotency.

    Connections are opened first, then all requests are released together.
    count is capped at 30. If `bodies` is given, one request per body is sent.
    For true single-packet attacks, use Burp's Repeater "Send group in parallel".
    """
    _check_url(url)
    payloads = bodies if bodies else [body] * count
    if len(payloads) > MAX_PARALLEL:
        raise ValueError(f"At most {MAX_PARALLEL} parallel requests allowed.")

    gate = asyncio.Event()
    limits = httpx.Limits(max_connections=len(payloads), max_keepalive_connections=len(payloads))
    async with _async_client(limits=limits) as client:
        # Warm up one connection per slot so the burst isn't serialised behind TCP/TLS setup.
        async def warm():
            try:
                await client.request("HEAD", url, headers=headers)
            except httpx.HTTPError:
                pass

        await asyncio.gather(*(warm() for _ in payloads))

        async def one(i: int, data: str):
            await gate.wait()
            t0 = time.perf_counter()
            try:
                r = await client.request(method, url, headers=headers, content=data.encode())
                res = _summary(r, (time.perf_counter() - t0) * 1000)
                res.pop("headers")
            except httpx.HTTPError as e:
                res = {"error": repr(e)}
            res["index"] = i
            return res

        tasks = [asyncio.create_task(one(i, d)) for i, d in enumerate(payloads)]
        await asyncio.sleep(0.05)
        gate.set()
        results = await asyncio.gather(*tasks)

    statuses = collections.Counter(r.get("status", "error") for r in results)
    bodies_seen = collections.Counter(r.get("body_snippet") for r in results if "body_snippet" in r)
    return {
        "sent": len(results),
        "status_counts": dict(statuses),
        "distinct_bodies": len(bodies_seen),
        "results": results,
        "hint": "Several 'success' responses for a one-time action suggests a race condition.",
    }


# --------------------------------------------------------------------------- comparer

@mcp.tool()
def compare_responses(requests: list[dict]) -> dict:
    """Send 2-4 requests through Burp and diff each response against the first.

    Each item: {"label", "url", "method", "headers", "body"}. Typical use: same
    endpoint with user A token vs user B token vs no token (IDOR/BOLA/BFLA checks).
    """
    if not 2 <= len(requests) <= 4:
        raise ValueError("Provide 2 to 4 requests.")
    for r in requests:
        _check_url(r["url"])

    out = []
    with _client() as client:
        for i, r in enumerate(requests):
            t0 = time.perf_counter()
            resp = client.request(
                r.get("method", "GET"), r["url"], headers=r.get("headers"),
                content=(r.get("body") or "").encode(),
            )
            out.append((r.get("label", f"req{i}"), resp, (time.perf_counter() - t0) * 1000))

    base_label, base, _ = out[0]
    report = []
    for label, resp, ms in out:
        entry = {"label": label, "status": resp.status_code, "length": len(resp.content),
                 "elapsed_ms": round(ms, 1)}
        if resp is not base:
            ha, hb = dict(base.headers), dict(resp.headers)
            entry["header_changes"] = {
                k: [ha.get(k), hb.get(k)] for k in sorted(set(ha) | set(hb))
                if ha.get(k) != hb.get(k) and k.lower() not in ("date", "content-length")
            }
            entry["body_vs_" + base_label] = _text_diff(base.text, resp.text, base_label, label)
        report.append(entry)
    return {"responses": report}


@mcp.tool()
def diff_text(a: str, b: str, label_a: str = "a", label_b: str = "b") -> dict:
    """Diff two blobs of text (e.g. two responses copied from Burp proxy history)."""
    return _text_diff(a, b, label_a, label_b, max_lines=300)


# --------------------------------------------------------------------------- websocket

@mcp.tool()
def websocket_exchange(
    url: str,
    messages: list[str],
    headers: dict[str, str] | None = None,
    origin: str | None = None,
    wait_seconds: float = 3.0,
) -> dict:
    """Open a WebSocket through Burp, send messages, and collect replies.

    Use to test WS authentication (omit/alter Cookie/Authorization), authorization
    (access other users' channels), Origin validation (set `origin`), and message
    input validation. Traffic appears in Burp's WebSocket history.
    """
    _check_url(url)
    proxy = urlparse(BURP_PROXY)
    transcript = []
    try:
        ws = websocket.create_connection(
            url,
            header=[f"{k}: {v}" for k, v in (headers or {}).items()],
            origin=origin,
            http_proxy_host=proxy.hostname,
            http_proxy_port=proxy.port or 8080,
            proxy_type="http",
            sslopt={"cert_reqs": ssl.CERT_NONE, "check_hostname": False},
            timeout=wait_seconds,
        )
    except Exception as e:  # handshake rejected is itself a useful result
        return {"connected": False, "error": repr(e),
                "hint": "A rejected handshake with a bad Origin/no auth is the secure outcome."}

    def drain():
        deadline = time.time() + wait_seconds
        while time.time() < deadline:
            try:
                transcript.append({"dir": "recv", "data": str(ws.recv())[:2000]})
            except websocket.WebSocketTimeoutException:
                break
            except websocket.WebSocketConnectionClosedException:
                transcript.append({"dir": "closed"})
                return False
        return True

    try:
        alive = drain()  # server greeting, if any
        for m in messages:
            if not alive:
                break
            ws.send(m)
            transcript.append({"dir": "sent", "data": m[:2000]})
            alive = drain()
    finally:
        ws.close()
    return {"connected": True, "transcript": transcript}


# --------------------------------------------------------------------------- sequencer

def _analyze(tokens: list[str]) -> dict:
    tokens = [t for t in tokens if t]
    if not tokens:
        return {"error": "no tokens"}
    joined = "".join(tokens)
    freq = collections.Counter(joined)
    entropy_per_char = -sum((c / len(joined)) * math.log2(c / len(joined)) for c in freq.values())
    lengths = [len(t) for t in tokens]
    charset = "".join(sorted(freq))
    prefix = os.path.commonprefix(tokens)
    suffix = os.path.commonprefix([t[::-1] for t in tokens])[::-1]

    # Per-position variability: positions that never change carry no randomness.
    min_len = min(lengths)
    static_positions = sum(1 for i in range(min_len) if len({t[i] for t in tokens}) == 1)

    numeric = all(t.isdigit() for t in tokens)
    sequential = False
    if numeric and len(tokens) > 2:
        nums = [int(t) for t in tokens]
        deltas = {b - a for a, b in zip(nums, nums[1:])}
        sequential = len(deltas) <= 2

    est_bits = round(entropy_per_char * (sum(lengths) / len(lengths) - static_positions), 1)
    verdict = "looks random"
    if len(set(tokens)) < len(tokens) or sequential or est_bits < 64:
        verdict = "WEAK - investigate (duplicates, sequential values, or < 64 bits estimated)"
    return {
        "samples": len(tokens),
        "unique": len(set(tokens)),
        "length_min_max": [min(lengths), max(lengths)],
        "charset": charset if len(charset) <= 80 else f"{len(charset)} distinct chars",
        "entropy_bits_per_char": round(entropy_per_char, 3),
        "static_positions": static_positions,
        "common_prefix": prefix,
        "common_suffix": suffix,
        "numeric_sequential": sequential,
        "estimated_entropy_bits": est_bits,
        "verdict": verdict,
        "note": "Heuristic only - small samples cannot prove randomness.",
    }


@mcp.tool()
def collect_tokens(
    url: str,
    source: str,
    name_or_regex: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: str = "",
    samples: int = 20,
    delay_ms: int = 200,
) -> dict:
    """Request the same endpoint repeatedly and analyse the issued tokens
    (session IDs, CSRF tokens, reset tokens).

    source: "cookie" (name_or_regex = cookie name), "header" (header name),
    or "body" (regex with one capture group). samples capped at 200.
    """
    _check_url(url)
    samples = min(samples, MAX_TOKEN_SAMPLES)
    rx = re.compile(name_or_regex) if source == "body" else None
    tokens = []
    with _client() as client:
        for _ in range(samples):
            r = client.request(method, url, headers=headers, content=body.encode())
            val = None
            if source == "cookie":
                val = r.cookies.get(name_or_regex)
            elif source == "header":
                val = r.headers.get(name_or_regex)
            elif source == "body":
                m = rx.search(r.text)
                val = m.group(1) if m else None
            else:
                raise ValueError("source must be cookie, header or body")
            if val:
                tokens.append(val)
            client.cookies.clear()
            time.sleep(delay_ms / 1000)
    result = _analyze(tokens)
    result["examples_masked"] = [_mask(t) for t in tokens[:3]]
    return result


@mcp.tool()
def analyze_tokens(tokens: list[str]) -> dict:
    """Analyse a list of tokens you already collected (randomness heuristics)."""
    return _analyze(tokens)


# --------------------------------------------------------------------------- TLS

@mcp.tool()
def tls_check(host: str, port: int = 443) -> dict:
    """Check which TLS versions the server accepts, its certificate, and HSTS.
    Connects directly (not via Burp, which would replace the certificate)."""
    _check_host(host)
    versions = {
        "TLSv1.0": ssl.TLSVersion.TLSv1, "TLSv1.1": ssl.TLSVersion.TLSv1_1,
        "TLSv1.2": ssl.TLSVersion.TLSv1_2, "TLSv1.3": ssl.TLSVersion.TLSv1_3,
    }
    supported = {}
    for name, v in versions.items():
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")
            ctx.minimum_version = ctx.maximum_version = v
            with socket.create_connection((host, port), timeout=8) as s:
                with ctx.wrap_socket(s, server_hostname=host) as t:
                    supported[name] = t.cipher()[0]
        except (ssl.SSLError, OSError, ValueError) as e:
            supported[name] = False if isinstance(e, ssl.SSLError) else f"n/a ({e.__class__.__name__})"

    cert_info, verify_error = {}, None
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=8) as s:
            with ctx.wrap_socket(s, server_hostname=host) as t:
                c = t.getpeercert()
        expires = datetime.strptime(c["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        cert_info = {
            "subject": dict(x[0] for x in c["subject"]),
            "issuer": dict(x[0] for x in c["issuer"]),
            "not_after": c["notAfter"],
            "days_left": (expires - datetime.now(timezone.utc)).days,
            "san": [v for _, v in c.get("subjectAltName", [])],
        }
    except ssl.SSLCertVerificationError as e:
        verify_error = e.verify_message
    except OSError as e:
        verify_error = repr(e)

    hsts = None
    try:
        r = httpx.get(f"https://{host}:{port}/", verify=False, timeout=10)
        hsts = r.headers.get("strict-transport-security")
    except httpx.HTTPError:
        pass

    issues = [f"{v} enabled" for v in ("TLSv1.0", "TLSv1.1") if supported.get(v)]
    if not supported.get("TLSv1.2") and not supported.get("TLSv1.3"):
        issues.append("no modern TLS version")
    if verify_error:
        issues.append(f"certificate not trusted: {verify_error}")
    if cert_info.get("days_left", 999) < 30:
        issues.append("certificate expires within 30 days")
    if not hsts:
        issues.append("HSTS header missing")
    elif "max-age" in hsts and int(re.search(r"max-age=(\d+)", hsts).group(1)) < 15552000:
        issues.append("HSTS max-age below 180 days")
    return {"protocols": supported, "certificate": cert_info, "hsts": hsts, "issues": issues,
            "note": "Cipher-suite level detail: run testssl.sh for a full audit."}


# --------------------------------------------------------------------------- client-side code

SECRET_PATTERNS = {
    "aws_access_key": r"\b(AKIA|ASIA)[0-9A-Z]{16}\b",
    "google_api_key": r"\bAIza[0-9A-Za-z_\-]{35}\b",
    "stripe_live_secret": r"\b[sr]k_live_[0-9A-Za-z]{20,}\b",
    "slack_token": r"\bxox[abprs]-[0-9A-Za-z\-]{10,}\b",
    "github_token": r"\bgh[pousr]_[0-9A-Za-z]{36,}\b",
    "private_key": r"-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----",
    "jwt": r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b",
    "generic_secret_assignment":
        r"(?i)[\"']?(api[_-]?key|secret|client[_-]?secret|access[_-]?token|password)[\"']?\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']",
}
RISK_PATTERNS = {
    "postMessage_listener": r"addEventListener\(\s*[\"']message[\"']",
    "postMessage_wildcard_target": r"postMessage\([^)]*,\s*[\"']\*[\"']",
    "localStorage_write": r"localStorage\.setItem\(",
    "sessionStorage_write": r"sessionStorage\.setItem\(",
    "innerHTML_sink": r"\.innerHTML\s*=",
    "document_write_sink": r"document\.write\(",
    "eval_sink": r"\beval\(",
    "location_from_hash_or_search": r"location\.(hash|search)",
    "internal_url": r"https?://(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|[a-z0-9.-]*\.(?:internal|local|corp))\b",
}


@mcp.tool()
def scan_client_code(url: str, extra_script_urls: list[str] | None = None) -> dict:
    """Fetch a page and its in-scope JavaScript through Burp and look for exposed
    secrets (masked in output), reachable source maps, third-party scripts, and
    risky client-side patterns (postMessage, storage, DOM sinks) to review manually."""
    _check_url(url)
    findings, third_party, maps = [], set(), []
    with _client(follow_redirects=True) as client:
        page = client.get(url)
        html = page.text
        srcs = re.findall(r"<script[^>]+src=[\"']([^\"']+)[\"']", html, re.I)
        script_urls = []
        for s in srcs + (extra_script_urls or []):
            full = urljoin(str(page.url), s)
            try:
                _check_url(full)
                script_urls.append(full)
            except ValueError:
                third_party.add(urlparse(full).hostname or full)
        inline = "\n".join(re.findall(r"<script(?![^>]*src)[^>]*>(.*?)</script>", html, re.I | re.S))

        sources = [("inline/page", html + "\n" + inline)]
        for s in dict.fromkeys(script_urls[:MAX_SCRIPTS]):
            try:
                r = client.get(s)
                sources.append((s, r.text))
            except httpx.HTTPError as e:
                findings.append({"source": s, "type": "fetch_error", "detail": repr(e)})

        for name, text in sources:
            for kind, pat in SECRET_PATTERNS.items():
                for m in re.finditer(pat, text):
                    val = m.group(m.lastindex) if m.lastindex else m.group(0)
                    findings.append({"source": name, "type": f"secret:{kind}", "value": _mask(val)})
            for kind, pat in RISK_PATTERNS.items():
                n = len(re.findall(pat, text))
                if n:
                    findings.append({"source": name, "type": f"review:{kind}", "count": n})
            sm = re.search(r"sourceMappingURL=([^\s*]+)", text)
            if sm and name != "inline/page":
                map_url = urljoin(name, sm.group(1))
                if not map_url.startswith("data:"):
                    try:
                        _check_url(map_url)
                        st = client.get(map_url).status_code
                        maps.append({"map": map_url, "status": st, "exposed": st == 200})
                    except (ValueError, httpx.HTTPError):
                        pass

    return {
        "page": url,
        "scripts_scanned": len(sources) - 1,
        "findings": findings,
        "source_maps": maps,
        "third_party_script_hosts": sorted(third_party),
        "note": "review:* items are leads, not vulnerabilities - confirm in a browser "
                "(Playwright MCP) or Burp's DOM Invader.",
    }


# --------------------------------------------------------------------------- callback listener

_callbacks: list[dict] = []
_listener: dict = {}


class _CallbackHandler(http.server.BaseHTTPRequestHandler):
    def _log(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(min(length, 10_000)).decode(errors="replace") if length else ""
        _callbacks.append({
            "time": datetime.now(timezone.utc).isoformat(),
            "client": self.client_address[0],
            "method": self.command,
            "path": self.path,
            "headers": dict(self.headers),
            "body": body,
        })
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok")

    do_GET = do_POST = do_PUT = do_HEAD = do_OPTIONS = _log

    def log_message(self, *args):
        pass


@mcp.tool()
def callback_start(port: int = 8765, bind: str = "0.0.0.0", public_base_url: str | None = None) -> dict:
    """Start a local HTTP callback listener (Collaborator substitute for Community)
    for confirming blind SSRF / blind XSS / out-of-band behaviour.

    The target must be able to reach this machine: on the internet, expose it with a
    tunnel (e.g. cloudflared) and pass that URL as public_base_url. HTTP only, no DNS.
    """
    if not _listener:
        srv = http.server.ThreadingHTTPServer((bind, port), _CallbackHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        _listener.update(server=srv, port=port, base=public_base_url or f"http://<your-ip>:{port}")
    elif public_base_url:
        _listener["base"] = public_base_url
    token = secrets.token_hex(6)
    return {"listening_on": f"{bind}:{_listener['port']}",
            "payload_url": f"{_listener['base'].rstrip('/')}/{token}",
            "token": token,
            "hint": "Use payload_url in the test, then call callback_poll(token)."}


@mcp.tool()
def callback_poll(token: str | None = None) -> dict:
    """List interactions received by the callback listener (optionally filtered by token)."""
    hits = [c for c in _callbacks if not token or token in c["path"]]
    return {"running": bool(_listener), "interactions": hits}


@mcp.tool()
def callback_stop() -> dict:
    """Stop the callback listener and clear recorded interactions."""
    if _listener:
        _listener["server"].shutdown()
        _listener.clear()
    _callbacks.clear()
    return {"stopped": True}


@mcp.tool()
def show_scope() -> dict:
    """Show the hosts this companion is allowed to contact and the Burp proxy in use."""
    return {"scope_file": str(SCOPE_FILE), "allowed_hosts": _load_scope(), "burp_proxy": BURP_PROXY}


if __name__ == "__main__":
    mcp.run()
