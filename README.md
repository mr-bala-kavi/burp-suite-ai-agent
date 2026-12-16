# burp-suite-ai-agent

Claude Code + Burp Suite **Community** setup for authorized web/API security testing.

| MCP server | What it gives |
|---|---|
| `burp` (official, via plugin, port 9876) | Proxy/WS history, send HTTP/1+2, Repeater, Intruder (send only), encode/decode, intercept, options |
| `burp-companion` (this repo, `burp_companion/server.py`) | Tools Community lacks (below) — all traffic goes through Burp proxy `127.0.0.1:8080` |
| `playwright` | Real browser proxied through Burp, for DOM / client-side checks |

## Setup

1. `pip install -r requirements.txt`
2. Burp: Proxy listener on `127.0.0.1:8080`, MCP extension enabled (port 9876).
3. Put **only authorized hosts** in `scope.json`:
   ```json
   { "allowed_hosts": ["app.example.com", "*.api.example.com"] }
   ```
   The companion refuses every host not listed. (Playwright is not scope-enforced — set Burp's target scope too.)
4. Restart Claude Code in this folder and approve the project MCP servers.

## burp-companion tools → checklist coverage

| Tool | Checklist items |
|---|---|
| `send_parallel` (max 30) | Race conditions, duplicate orders, idempotency, coupon/limit reuse |
| `compare_responses`, `diff_text` | Comparer: IDOR/BOLA/BFLA, auth bypass, boolean-based checks |
| `websocket_exchange` | WebSocket authentication, authorization, Origin validation, input validation |
| `collect_tokens`, `analyze_tokens` | Sequencer-style: session ID / CSRF / reset token randomness |
| `tls_check` | TLS versions, certificate, HSTS |
| `scan_client_code` | Secrets in JS (masked), source map exposure, third-party scripts, postMessage/storage/DOM-sink leads |
| `callback_start` / `callback_poll` / `callback_stop` | Collaborator substitute (HTTP only) for blind SSRF / blind XSS confirmation |
| `show_scope` | Show allowed hosts and proxy |

## Still not possible on Community from MCP

- Reading Burp's **site map** and **Intruder results** — needs a Java (Montoya) Burp extension; install a JDK to build one.
- Burp Scanner and Collaborator (DNS) — Professional only.
- True single-packet race attacks — use Repeater "Send group in parallel" in the Burp UI.
- Server-side reviews (malware scanning, archive extraction, execution risk) — need server/code access.
