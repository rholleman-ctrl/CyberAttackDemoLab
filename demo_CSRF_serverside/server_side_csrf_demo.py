import hmac
import html
import json
import secrets
import threading
import time
from datetime import datetime
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ALLOWED_ORIGIN = "http://localhost:8001"
GIF_1X1 = (
    b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!"
    b"\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00"
    b"\x00\x02\x02D\x01\x00;"
)

state_lock = threading.Lock()
state = {
    "mode": "vulnerable",  # vulnerable | origin_post | full_server_side
    "balance": 2500,
    "sessions": {},        # session_id -> {"user": ..., "csrf_token": ..., "created_at": ...}
    "transactions": [],
    "logs": [],
    "last_pipeline": None,
}


class ReusableHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


def now_str():
    return datetime.now().strftime("%H:%M:%S")


def build_session_cookie(session_id):
    # Intentionally uses SameSite=None; Secure so Chrome sends the cookie cross-site
    # and students can observe SERVER-SIDE CSRF protection in isolation.
    return f"mybank_session={session_id}; Path=/; HttpOnly; SameSite=None; Secure"


BANK_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Tab 1 — MyBank.com (localhost:8001)</title>
  <style>
    * { box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; }
    body { margin: 0; background: #0f172a; color: #e2e8f0; padding: 20px; }
    .container { max-width: 1100px; margin: 0 auto; }
    .banner-warn { background: #78350f; border: 1px solid #f59e0b; padding: 12px 16px; border-radius: 10px; margin-bottom: 16px; display: none; }
    .topbar { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 16px; display: flex; flex-wrap: wrap; gap: 12px; align-items: center; justify-content: space-between; margin-bottom: 18px; }
    .brand { font-size: 1.35rem; font-weight: 700; color: #38bdf8; }
    .badge { display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 0.8rem; font-weight: 600; }
    .badge-ok { background: #064e3b; color: #6ee7b7; border: 1px solid #10b981; }
    .badge-off { background: #7f1d1d; color: #fca5a5; border: 1px solid #ef4444; }
    .badge-info { background: #1e3a8a; color: #93c5fd; border: 1px solid #3b82f6; }
    .btn { border: none; border-radius: 8px; padding: 8px 14px; font-weight: 600; cursor: pointer; background: #334155; color: #f8fafc; transition: 0.15s; font-size: 0.88rem; }
    .btn:hover { background: #475569; }
    .btn.active-vuln { background: #dc2626; }
    .btn.active-origin { background: #2563eb; }
    .btn.active-secure { background: #059669; }
    .btn-primary { background: #0284c7; }
    .btn-primary:hover { background: #0369a1; }
    .btn-sm { padding: 5px 10px; font-size: 0.78rem; }
    .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 18px; margin-bottom: 18px; }
    @media (max-width: 860px) { .grid { grid-template-columns: 1fr; } }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 18px; margin-bottom: 18px; }
    .grid .card { margin-bottom: 0; }
    h2 { margin-top: 0; font-size: 1.02rem; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.04em; display: flex; justify-content: space-between; align-items: center; gap: 8px; }
    .saldo { font-size: 2.4rem; font-weight: 800; color: #4ade80; margin: 8px 0 14px; transition: color 0.3s; }
    .saldo.drop { color: #f87171; }
    label { display: block; font-size: 0.85rem; color: #cbd5e1; margin-top: 10px; }
    input { width: 100%; padding: 9px 11px; margin-top: 4px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; }
    table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
    th, td { text-align: left; padding: 8px; border-bottom: 1px solid #334155; }
    th { color: #94a3b8; }
    .step { display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; padding: 9px 12px; border-radius: 8px; background: #0f172a; border-left: 4px solid #475569; margin-bottom: 8px; font-size: 0.84rem; }
    .step-pass { border-left-color: #22c55e; }
    .step-fail { border-left-color: #ef4444; background: #2a1215; }
    .step-skip { border-left-color: #f59e0b; opacity: 0.85; }
    .step-tag { font-weight: 700; font-size: 0.75rem; padding: 2px 8px; border-radius: 999px; white-space: nowrap; }
    .tag-pass { background: #064e3b; color: #6ee7b7; }
    .tag-fail { background: #7f1d1d; color: #fca5a5; }
    .tag-skip { background: #78350f; color: #fcd34d; }
    .log-entry { background: #0f172a; border-left: 4px solid #64748b; padding: 10px 12px; border-radius: 6px; margin-bottom: 10px; font-family: ui-monospace, monospace; font-size: 0.81rem; line-height: 1.5; }
    .log-ok { border-left-color: #22c55e; }
    .log-attack-ok { border-left-color: #ef4444; background: #2a1215; }
    .log-blocked { border-left-color: #3b82f6; }
    .hint { font-size: 0.84rem; color: #94a3b8; margin-top: 8px; line-height: 1.45; }
    code { background: #0f172a; padding: 2px 6px; border-radius: 4px; color: #38bdf8; font-family: ui-monospace, monospace; font-size: 0.82rem; }
    pre { background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 12px; overflow-x: auto; font-size: 0.79rem; line-height: 1.45; color: #e2e8f0; margin: 8px 0 0; }
    .code-bad { border-top: 3px solid #ef4444; }
    .code-good { border-top: 3px solid #22c55e; }
    .btn-row { display: flex; gap: 8px; margin-top: 12px; flex-wrap: wrap; }
  </style>
</head>
<body>
<div class="container">
  <div id="hostWarn" class="banner-warn">
    Note: open Tab 1 via <strong>http://localhost:8001</strong> (not 127.0.0.1), otherwise Chrome treats Tab 1 and Tab 2 as the same site!
  </div>

  <div class="topbar">
    <div>
      <div class="brand">🏦 MyBank.com <span style="font-size:0.8rem;color:#94a3b8;">(localhost:8001 — Server-Side CSRF Demo)</span></div>
      <div style="margin-top:6px;">
        Session cookie: <span id="authBadge" class="badge badge-off">Logged Out (no cookie)</span>
        <span style="margin-left:8px;font-size:0.82rem;color:#94a3b8;">Open Tab 2 at: <a href="http://127.0.0.1:8002" target="_blank" rel="noopener" style="color:#fbbf24;">http://127.0.0.1:8002</a></span>
      </div>
    </div>
    <div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;">
      <button id="m-vulnerable" class="btn" onclick="setMode('vulnerable')">1. Vulnerable</button>
      <button id="m-origin_post" class="btn" onclick="setMode('origin_post')">2. Origin + POST</button>
      <button id="m-full_server_side" class="btn" onclick="setMode('full_server_side')">3. Fully Protected (Token)</button>
      <button id="btnAuth" class="btn btn-primary" onclick="toggleAuth()">Log In (John Doe)</button>
      <button class="btn" onclick="resetDemo()">Reset</button>
    </div>
  </div>

  <div class="grid">
    <div class="card">
      <h2>John Doe's Account</h2>
      <div id="saldo" class="saldo">€ 2,500</div>
      <form id="transferForm" onsubmit="doTransfer(event, false)">
        <label>Recipient</label>
        <input id="toInput" value="Corner Bakery" required>
        <label>Amount (€)</label>
        <input id="amountInput" type="number" value="25" min="1" required>
        <input id="csrfInput" type="hidden">
        <div id="tokenInfo" class="hint"></div>
        <div class="btn-row">
          <button type="submit" class="btn btn-primary" style="flex:1;">Make Legitimate Transfer</button>
          <button type="button" class="btn" onclick="doTransfer(event, true)" title="Test how the server handles a same-origin POST with a missing token">Test without token</button>
        </div>
      </form>
      <div id="msg" class="hint"></div>
    </div>

    <div class="card">
      <h2>Transaction History (Live)</h2>
      <table>
        <thead><tr><th>Time</th><th>To</th><th>Amount</th><th>Origin</th></tr></thead>
        <tbody id="txBody"><tr><td colspan="4" style="color:#64748b;">No transactions yet</td></tr></tbody>
      </table>
    </div>
  </div>

  <div class="grid">
    <div class="card">
      <h2>Server-Side Validation Pipeline (Last Request)</h2>
      <div id="pipelineBox"><div class="hint">Send a request from Tab 1 or Tab 2 to inspect each server-side check step by step.</div></div>
    </div>

    <div class="card">
      <h2>
        Server-Side Session Store (In-Memory)
        <button class="btn btn-sm" onclick="rotateToken()">Rotate CSRF Token</button>
      </h2>
      <p class="hint" style="margin-top:0;">This table exists exclusively on the server (<code>localhost:8001</code>). Tab 2 (<code>127.0.0.1:8002</code>) can never read the token due to the Same-Origin Policy.</p>
      <table>
        <thead><tr><th>Session ID</th><th>User</th><th>Server CSRF Token</th></tr></thead>
        <tbody id="sessionBody"><tr><td colspan="3" style="color:#64748b;">No active sessions on the server</td></tr></tbody>
      </table>
    </div>
  </div>

  <div class="card">
    <h2>Live HTTP &amp; Server Inspector (incoming requests to /transfer)</h2>
    <p class="hint" style="margin-top:0;">Cookie settings in all modes: <code>SameSite=None; Secure; HttpOnly</code> — so Chrome always sends the cookie. Open <code>F12</code> → <strong>Network</strong> in Tab 2 to verify that the <strong>server</strong> blocks the request.</p>
    <div id="logs"><div class="hint">No requests received on /transfer yet.</div></div>
  </div>

  <div class="card">
    <h2>Code Comparison: Vulnerable vs. Secure Server-Side Handling (Python)</h2>
    <div class="grid" style="margin-bottom:0;">
      <div>
        <div class="badge badge-off">Vulnerable server code</div>
        <pre class="code-bad">def handle_transfer(request):
    # Only checks the session cookie:
    # Chrome attaches this automatically!
    session = get_session(request.cookies)
    if not session:
        return 401, "Not logged in"

    # FLAW 1: No HTTP method check (GET is also allowed)
    # FLAW 2: No Origin / Sec-Fetch-Site check
    # FLAW 3: No anti-CSRF token check
    transfer_money(request.params["to"], request.params["amount"])
    return 200, "Transfer executed"</pre>
      </div>
      <div>
        <div class="badge badge-ok">Secure server code (OWASP Defense in Depth)</div>
        <pre class="code-good">def handle_transfer(request):
    session = get_session(request.cookies)
    if not session:
        return 401, "Not logged in"

    # 1. Require POST for state-changing requests
    if request.method != "POST":
        return 405, "Method Not Allowed"

    # 2. Fetch Metadata &amp; Origin allowlist
    if not valid_origin_and_fetch_site(request.headers):
        return 403, "Cross-site request rejected"

    # 3. Synchronizer Token (constant-time comparison)
    token = request.form.get("csrf_token", "")
    if not hmac.compare_digest(token, session["csrf_token"]):
        return 403, "Invalid or missing CSRF token"

    transfer_money(request.form["to"], request.form["amount"])
    return 200, "Securely executed"</pre>
      </div>
    </div>
  </div>
</div>

<script>
  if (!location.hostname.includes("localhost")) {
    document.getElementById("hostWarn").style.display = "block";
  }

  let lastBalance = 2500;
  let isLoggedIn = false;

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  async function fetchState() {
    const res = await fetch("/api/state");
    const data = await res.json();
    isLoggedIn = data.logged_in;

    const badge = document.getElementById("authBadge");
    badge.textContent = isLoggedIn ? "Logged In (HttpOnly cookie active)" : "Logged Out (no cookie)";
    badge.className = "badge " + (isLoggedIn ? "badge-ok" : "badge-off");
    document.getElementById("btnAuth").textContent = isLoggedIn ? "Log Out" : "Log In (John Doe)";

    ["vulnerable", "origin_post", "full_server_side"].forEach(m => {
      const el = document.getElementById("m-" + m);
      el.className = "btn";
      if (data.mode === m) {
        if (m === "vulnerable") el.classList.add("active-vuln");
        if (m === "origin_post") el.classList.add("active-origin");
        if (m === "full_server_side") el.classList.add("active-secure");
      }
    });

    const saldoEl = document.getElementById("saldo");
    saldoEl.textContent = "€ " + data.balance.toLocaleString("en-US");
    if (data.balance < lastBalance) {
      saldoEl.classList.add("drop");
      setTimeout(() => saldoEl.classList.remove("drop"), 1200);
    }
    lastBalance = data.balance;

    document.getElementById("csrfInput").value = data.csrf_token || "";
    const tokenEl = document.getElementById("tokenInfo");
    if (data.mode === "full_server_side") {
      tokenEl.innerHTML = data.csrf_token
        ? `Cookie: <code>SameSite=None; Secure</code> | Server requires POST + Origin + <code>csrf_token=${esc(data.csrf_token)}</code>`
        : `Log in to generate a session-bound server-side CSRF token.`;
    } else if (data.mode === "origin_post") {
      tokenEl.innerHTML = `Cookie: <code>SameSite=None; Secure</code> | Server validates <code>POST</code> + <code>Sec-Fetch-Site</code> + <code>Origin</code>`;
    } else {
      tokenEl.innerHTML = `Cookie: <code>SameSite=None; Secure</code> (no server-side CSRF checks active)`;
    }

    const txBody = document.getElementById("txBody");
    if (data.transactions.length === 0) {
      txBody.innerHTML = '<tr><td colspan="4" style="color:#64748b;">No transactions yet</td></tr>';
    } else {
      txBody.innerHTML = data.transactions.map(t => `
        <tr>
          <td>${esc(t.time)}</td>
          <td>${esc(t.to)}</td>
          <td style="color:#f87171;font-weight:700;">- € ${esc(t.amount)}</td>
          <td>${esc(t.source)}</td>
        </tr>`).join("");
    }

    const sessionBody = document.getElementById("sessionBody");
    if (data.sessions.length === 0) {
      sessionBody.innerHTML = '<tr><td colspan="3" style="color:#64748b;">No active sessions on the server</td></tr>';
    } else {
      sessionBody.innerHTML = data.sessions.map(s => `
        <tr>
          <td><code>${esc(s.session_id)}</code></td>
          <td>${esc(s.user)}</td>
          <td><code>${esc(s.csrf_token)}</code></td>
        </tr>`).join("");
    }

    const pipelineBox = document.getElementById("pipelineBox");
    if (!data.last_pipeline) {
      pipelineBox.innerHTML = '<div class="hint">Send a request from Tab 1 or Tab 2 to inspect each server-side check step by step.</div>';
    } else {
      const p = data.last_pipeline;
      pipelineBox.innerHTML = `
        <div class="hint" style="margin-top:0;margin-bottom:10px;">
          Last request: <code>${esc(p.method)} /transfer</code> → <strong>HTTP ${esc(p.status)}</strong> (${esc(p.time)})
        </div>
        ${p.checks.map(c => {
          const cls = c.state === "pass" ? "step-pass" : c.state === "fail" ? "step-fail" : "step-skip";
          const tagCls = c.state === "pass" ? "tag-pass" : c.state === "fail" ? "tag-fail" : "tag-skip";
          const label = c.state === "pass" ? "PASSED" : c.state === "fail" ? "BLOCKED" : "SKIPPED";
          return `<div class="step ${cls}">
            <div>
              <strong>${esc(c.name)}</strong><br>
              <span style="color:#94a3b8;">${esc(c.detail)}</span>
            </div>
            <span class="step-tag ${tagCls}">${label}</span>
          </div>`;
        }).join("")}`;
    }

    const logsEl = document.getElementById("logs");
    if (data.logs.length === 0) {
      logsEl.innerHTML = '<div class="hint">No requests received on /transfer yet.</div>';
    } else {
      logsEl.innerHTML = data.logs.map(l => {
        const isCrossSite = l.is_cross_site;
        const cls = l.status === 200 ? (isCrossSite ? "log-attack-ok" : "log-ok") : "log-blocked";
        return `<div class="log-entry ${cls}">
          <strong>[${esc(l.time)}] ${esc(l.method)} ${esc(l.path)} → HTTP ${esc(l.status)}</strong><br>
          Origin: <code>${esc(l.origin)}</code> | Referer: <code>${esc(l.referer)}</code> | Sec-Fetch-Site: <code>${esc(l.sec_fetch_site)}</code><br>
          Cookie sent by Chrome: <code>${esc(l.cookie)}</code> | CSRF token: <code>${esc(l.token)}</code><br>
          Mode: <code>${esc(l.mode)}</code> → <strong>${esc(l.reason)}</strong>
        </div>`;
      }).join("");
    }
  }

  async function toggleAuth() {
    await fetch(isLoggedIn ? "/api/logout" : "/api/login", { method: "POST" });
    fetchState();
  }

  async function setMode(mode) {
    await fetch("/api/mode", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: "mode=" + encodeURIComponent(mode)
    });
    fetchState();
  }

  async function rotateToken() {
    await fetch("/api/rotate-token", { method: "POST" });
    fetchState();
  }

  async function resetDemo() {
    await fetch("/api/reset", { method: "POST" });
    document.getElementById("msg").textContent = "";
    fetchState();
  }

  async function doTransfer(e, omitToken) {
    if (e) e.preventDefault();
    const payload = {
      to: document.getElementById("toInput").value,
      amount: document.getElementById("amountInput").value,
      ajax: "1"
    };
    if (!omitToken) {
      payload.csrf_token = document.getElementById("csrfInput").value;
    }
    const res = await fetch("/transfer", {
      method: "POST",
      body: new URLSearchParams(payload)
    });
    const data = await res.json();
    document.getElementById("msg").textContent = `HTTP ${data.status}: ${data.message}`;
    fetchState();
  }

  fetchState();
  setInterval(fetchState, 1000);
</script>
</body>
</html>
"""

ATTACKER_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Tab 2 — External Site (127.0.0.1:8002)</title>
  <style>
    * { box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; }
    body { margin: 0; background: #0f172a; color: #e2e8f0; padding: 20px; }
    .container { max-width: 820px; margin: 0 auto; }
    .banner-warn { background: #78350f; border: 1px solid #f59e0b; padding: 12px 16px; border-radius: 10px; margin-bottom: 16px; display: none; }
    .topbar { background: #1e293b; border: 1px solid #f59e0b; border-radius: 12px; padding: 18px; margin-bottom: 18px; }
    .brand { font-size: 1.35rem; font-weight: 700; color: #fbbf24; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 18px; margin-bottom: 16px; }
    h2 { margin-top: 0; font-size: 1.02rem; color: #fbbf24; text-transform: uppercase; letter-spacing: 0.04em; }
    .btn { border: none; border-radius: 8px; padding: 10px 16px; font-weight: 700; cursor: pointer; width: 100%; transition: 0.15s; font-size: 0.92rem; }
    .btn-warn { background: #dc2626; color: #f8fafc; }
    .btn-warn:hover { background: #b91c1c; }
    .btn-sec { background: #334155; color: #f8fafc; margin-top: 8px; }
    .btn-sec:hover { background: #475569; }
    .status { margin-top: 10px; padding: 10px 12px; border-radius: 8px; background: #0f172a; border-left: 4px solid #38bdf8; color: #cbd5e1; display: none; font-size: 0.86rem; }
    details { margin-top: 12px; background: #0f172a; padding: 10px 12px; border-radius: 8px; border: 1px solid #334155; }
    summary { cursor: pointer; color: #38bdf8; font-weight: 600; font-size: 0.86rem; }
    pre { overflow-x: auto; font-size: 0.8rem; color: #e2e8f0; margin: 10px 0 0; }
    code { background: #0f172a; padding: 2px 6px; border-radius: 4px; color: #38bdf8; }
    p { font-size: 0.9rem; color: #cbd5e1; line-height: 1.45; }
  </style>
</head>
<body>
<div class="container">
  <div id="hostWarn" class="banner-warn">
    Note: open Tab 2 via <strong>http://127.0.0.1:8002</strong> (not localhost), otherwise Chrome will not treat this as cross-site!
  </div>

  <div class="topbar">
    <div class="brand">🌐 External-Action.demo (127.0.0.1:8002)</div>
    <p style="margin:6px 0 0;">Separate Chrome tab on a different origin than <code>http://localhost:8001</code>. The three test scenarios below send real cross-site HTTP requests to MyBank.com.</p>
  </div>

  <div class="card">
    <h2>Scenario 1: Cross-Site POST without CSRF Token</h2>
    <p>Sends a real <code>POST</code> request to <code>http://localhost:8001/transfer</code> via a hidden <code>&lt;iframe&gt;</code>. Chrome attaches the session cookie automatically, but also adds <code>Origin: http://127.0.0.1:8002</code> and <code>Sec-Fetch-Site: cross-site</code>.</p>

    <form action="http://localhost:8001/transfer" method="POST" target="hidden_frame_1">
      <input type="hidden" name="to" value="External_Recipient (POST)">
      <input type="hidden" name="amount" value="500">
      <button type="submit" class="btn btn-warn" onclick="showStatus('s1')">Send Cross-Site POST (€500 without token)</button>
    </form>
    <iframe name="hidden_frame_1" style="display:none;"></iframe>

    <form action="http://localhost:8001/transfer" method="POST" target="_blank">
      <input type="hidden" name="to" value="External_Recipient (POST new tab)">
      <input type="hidden" name="amount" value="500">
      <button type="submit" class="btn btn-sec">Variant: Open server response (HTTP 200 / 403) in a new tab</button>
    </form>
    <div id="s1" class="status">Cross-site POST sent. Check Tab 1 for the <strong>Server-Side Validation Pipeline</strong> and <strong>Live HTTP Inspector</strong>!</div>

    <details>
      <summary>View HTML source code of Scenario 1</summary>
      <pre>&lt;form action="http://localhost:8001/transfer" method="POST" target="hidden_frame_1"&gt;
  &lt;input type="hidden" name="to" value="External_Recipient (POST)"&gt;
  &lt;input type="hidden" name="amount" value="500"&gt;
&lt;/form&gt;</pre>
    </details>
  </div>

  <div class="card">
    <h2>Scenario 2: Cross-Site POST with Guessed CSRF Token</h2>
    <p>Simulates an external page submitting a random token (<code>csrf_token=guessed_token_12345</code>). Because the real token only exists in the server-side Session Store and the DOM of <code>localhost:8001</code>, server-side verification fails.</p>

    <form action="http://localhost:8001/transfer" method="POST" target="hidden_frame_2">
      <input type="hidden" name="to" value="External_Recipient (Bad Token)">
      <input type="hidden" name="amount" value="300">
      <input type="hidden" name="csrf_token" value="guessed_token_12345">
      <button type="submit" class="btn btn-warn" onclick="showStatus('s2')">Send Cross-Site POST (€300 with forged token)</button>
    </form>
    <iframe name="hidden_frame_2" style="display:none;"></iframe>
    <div id="s2" class="status">Cross-site POST with invalid token sent. Check the result in Tab 1.</div>

    <details>
      <summary>View HTML source code of Scenario 2</summary>
      <pre>&lt;form action="http://localhost:8001/transfer" method="POST" target="hidden_frame_2"&gt;
  &lt;input type="hidden" name="to" value="External_Recipient (Bad Token)"&gt;
  &lt;input type="hidden" name="amount" value="300"&gt;
  &lt;input type="hidden" name="csrf_token" value="guessed_token_12345"&gt;
&lt;/form&gt;</pre>
    </details>
  </div>

  <div class="card">
    <h2>Scenario 3: Cross-Site GET via Hidden &lt;img&gt; Tag</h2>
    <p>Demonstrates why a server must never process state changes via <code>GET</code>: a single image tag triggers a request with the session cookie without any form submission.</p>
    <button class="btn btn-sec" onclick="triggerImgTest()">Load hidden &lt;img&gt; request (€250 via GET)</button>
    <div id="imgHolder"></div>
    <div id="s3" class="status">Cross-site GET via &lt;img&gt; fired to <code>http://localhost:8001/transfer</code>. Check Tab 1 (HTTP 200 in mode 1, HTTP 405 in modes 2 &amp; 3).</div>

    <details>
      <summary>View HTML source code of Scenario 3</summary>
      <pre>&lt;img src="http://localhost:8001/transfer?to=External_GET&amp;amount=250&amp;format=img" width="1" height="1"&gt;</pre>
    </details>
  </div>
</div>

<script>
  if (!location.hostname.includes("127.0.0.1")) {
    document.getElementById("hostWarn").style.display = "block";
  }

  function showStatus(id) {
    document.getElementById(id).style.display = "block";
  }

  function triggerImgTest() {
    const img = document.createElement("img");
    img.width = 1;
    img.height = 1;
    img.src = "http://localhost:8001/transfer?to=External_GET&amount=250&format=img&nocache=" + Date.now();
    document.getElementById("imgHolder").appendChild(img);
    showStatus("s3");
  }
</script>
</body>
</html>
"""


class BankHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def get_session_id(self):
        raw = self.headers.get("Cookie", "")
        cookie = SimpleCookie()
        cookie.load(raw)
        if "mybank_session" in cookie:
            return cookie["mybank_session"].value
        return None

    def send_json(self, code, payload, extra_headers=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def check_origin_and_fetch_metadata(self, origin, referer, sec_fetch_site):
        # 1. Fetch Metadata (modern browsers like Chrome send Sec-Fetch-Site)
        if sec_fetch_site and sec_fetch_site != "same-origin":
            return False, f"Sec-Fetch-Site is '{sec_fetch_site}' (required: 'same-origin')"

        # 2. Origin header or Referer fallback against strict allowlist
        if origin:
            if origin != ALLOWED_ORIGIN:
                return False, f"Origin '{origin}' is not on the allowlist ({ALLOWED_ORIGIN})"
            return True, f"Origin '{origin}' and Sec-Fetch-Site '{sec_fetch_site or 'N/A'}' approved"

        if referer:
            if referer == ALLOWED_ORIGIN or referer.startswith(ALLOWED_ORIGIN + "/"):
                return True, f"Referer '{referer}' matches allowlist ({ALLOWED_ORIGIN})"
            return False, f"Referer '{referer}' is not on the allowlist ({ALLOWED_ORIGIN})"

        return False, "Both Origin and Referer headers are missing (fail-closed)"

    def handle_transfer(self, method, params):
        to = (params.get("to", ["Unknown"])[0] or "Unknown")[:40]
        try:
            amount = max(1, int(params.get("amount", ["0"])[0]))
        except ValueError:
            amount = 0
        submitted_token = params.get("csrf_token", [""])[0]
        is_ajax = params.get("ajax", ["0"])[0] == "1"
        is_img = params.get("format", [""])[0] == "img"

        origin = self.headers.get("Origin", "")
        referer = self.headers.get("Referer", "")
        sec_fetch_site = self.headers.get("Sec-Fetch-Site", "")
        session_id = self.get_session_id()

        is_cross_site = (
            (sec_fetch_site and sec_fetch_site != "same-origin")
            or (origin and origin != ALLOWED_ORIGIN)
            or (not origin and referer and not referer.startswith(ALLOWED_ORIGIN))
        )

        checks = []
        with state_lock:
            mode = state["mode"]
            session = state["sessions"].get(session_id) if session_id else None

            # Step 1: Session cookie check
            if not session:
                checks.append({
                    "name": "1. Session Cookie & Server Session Store",
                    "state": "fail",
                    "detail": "No valid session cookie received or session does not exist on the server."
                })
                status = 401
                reason = "BLOCKED: No valid session cookie (log in on Tab 1 first)."
            else:
                checks.append({
                    "name": "1. Session Cookie & Server Session Store",
                    "state": "pass",
                    "detail": f"Valid session found ({session_id}) for {session['user']}."
                })
                status = 200
                reason = ""

                # Step 2: HTTP method enforcement
                if mode in ("origin_post", "full_server_side"):
                    if method != "POST":
                        checks.append({
                            "name": "2. Enforce HTTP Method (POST Required)",
                            "state": "fail",
                            "detail": f"Received method is {method}; state changes via GET are forbidden."
                        })
                        status = 405
                        reason = "BLOCKED (HTTP 405): State changes are only allowed via POST."
                    else:
                        checks.append({
                            "name": "2. Enforce HTTP Method (POST Required)",
                            "state": "pass",
                            "detail": "HTTP POST received."
                        })
                else:
                    checks.append({
                        "name": "2. Enforce HTTP Method (POST Required)",
                        "state": "skip",
                        "detail": f"Vulnerable mode: {method} is accepted without validation."
                    })

                # Step 3: Origin / Referer & Sec-Fetch-Site check
                if status == 200:
                    if mode in ("origin_post", "full_server_side"):
                        ok_origin, origin_detail = self.check_origin_and_fetch_metadata(
                            origin, referer, sec_fetch_site
                        )
                        if not ok_origin:
                            checks.append({
                                "name": "3. Sec-Fetch-Site & Origin/Referer Allowlist",
                                "state": "fail",
                                "detail": origin_detail
                            })
                            status = 403
                            reason = f"BLOCKED (HTTP 403): {origin_detail}."
                        else:
                            checks.append({
                                "name": "3. Sec-Fetch-Site & Origin/Referer Allowlist",
                                "state": "pass",
                                "detail": origin_detail
                            })
                    else:
                        checks.append({
                            "name": "3. Sec-Fetch-Site & Origin/Referer Allowlist",
                            "state": "skip",
                            "detail": "Vulnerable mode: server does not verify origin headers."
                        })

                # Step 4: Synchronizer Token Pattern
                if status == 200:
                    if mode == "full_server_side":
                        expected = session["csrf_token"]
                        if not submitted_token or not hmac.compare_digest(submitted_token, expected):
                            checks.append({
                                "name": "4. Synchronizer CSRF Token (hmac.compare_digest)",
                                "state": "fail",
                                "detail": f"Received token '{submitted_token or '(missing)'}' does not match server-side token."
                            })
                            status = 403
                            reason = "BLOCKED (HTTP 403): Session cookie was valid, but the server-side CSRF token is missing or invalid."
                        else:
                            checks.append({
                                "name": "4. Synchronizer CSRF Token (hmac.compare_digest)",
                                "state": "pass",
                                "detail": "Submitted token matches the server-side Session Store exactly."
                            })
                    else:
                        checks.append({
                            "name": "4. Synchronizer CSRF Token (hmac.compare_digest)",
                            "state": "skip",
                            "detail": "Not active in this mode."
                        })

                if status == 200:
                    state["balance"] -= amount
                    source = "MyBank.com (Same-Origin)" if not is_cross_site else f"EXTERNAL ({origin or referer or 'unknown'})"
                    state["transactions"].insert(0, {
                        "time": now_str(),
                        "to": to,
                        "amount": amount,
                        "source": source,
                    })
                    reason = f"EXECUTED: €{amount} transferred to {to}."

            t_now = now_str()
            state["last_pipeline"] = {
                "time": t_now,
                "method": method,
                "status": status,
                "checks": checks,
            }
            state["logs"].insert(0, {
                "time": t_now,
                "method": method,
                "path": "/transfer",
                "origin": origin or "(no Origin)",
                "referer": referer or "(no Referer)",
                "sec_fetch_site": sec_fetch_site or "(no header)",
                "cookie": f"mybank_session={session_id}" if session_id else "NO COOKIE",
                "token": submitted_token or "(missing)",
                "mode": mode,
                "status": status,
                "reason": reason,
                "is_cross_site": is_cross_site,
            })
            state["logs"] = state["logs"][:12]

        if is_ajax:
            self.send_json(status, {"status": status, "message": reason})
        elif is_img:
            self.send_response(status)
            self.send_header("Content-Type", "image/gif")
            self.send_header("Content-Length", str(len(GIF_1X1)))
            self.end_headers()
            self.wfile.write(GIF_1X1)
        else:
            page = (
                f"<!DOCTYPE html><html lang='en'><body style='background:#0f172a;color:#e2e8f0;font-family:system-ui,sans-serif;padding:24px;'>"
                f"<div style='max-width:600px;margin:0 auto;background:#1e293b;border:1px solid #334155;border-radius:12px;padding:20px;'>"
                f"<h2 style='margin-top:0;color:#38bdf8;'>MyBank.com — HTTP {status}</h2>"
                f"<p>{html.escape(reason)}</p>"
                f"<p><a href='http://localhost:8001' style='color:#fbbf24;'>Back to MyBank.com (Tab 1)</a></p>"
                f"</div></body></html>"
            ).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/":
            body = BANK_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif parsed.path == "/api/state":
            session_id = self.get_session_id()
            with state_lock:
                session = state["sessions"].get(session_id) if session_id else None
                payload = {
                    "logged_in": session is not None,
                    "mode": state["mode"],
                    "balance": state["balance"],
                    "csrf_token": session["csrf_token"] if session else "",
                    "sessions": [
                        {
                            "session_id": sid,
                            "user": info["user"],
                            "csrf_token": info["csrf_token"],
                        }
                        for sid, info in state["sessions"].items()
                    ],
                    "transactions": state["transactions"],
                    "logs": state["logs"],
                    "last_pipeline": state["last_pipeline"],
                }
            self.send_json(200, payload)
        elif parsed.path == "/transfer":
            params = parse_qs(parsed.query)
            self.handle_transfer("GET", params)
        else:
            self.send_error(404)

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", 0))
        raw_body = self.rfile.read(length).decode("utf-8", errors="ignore")
        params = parse_qs(raw_body)

        if parsed.path == "/api/login":
            session_id = "john_" + secrets.token_hex(6)
            csrf_token = secrets.token_hex(12)
            with state_lock:
                state["sessions"][session_id] = {
                    "user": "John Doe",
                    "csrf_token": csrf_token,
                    "created_at": now_str(),
                }
            self.send_json(200, {"ok": True}, [("Set-Cookie", build_session_cookie(session_id))])

        elif parsed.path == "/api/logout":
            session_id = self.get_session_id()
            with state_lock:
                if session_id in state["sessions"]:
                    del state["sessions"][session_id]
            self.send_json(
                200,
                {"ok": True},
                [("Set-Cookie", "mybank_session=; Path=/; Max-Age=0; HttpOnly; SameSite=None; Secure")],
            )

        elif parsed.path == "/api/mode":
            new_mode = params.get("mode", ["vulnerable"])[0]
            if new_mode in ("vulnerable", "origin_post", "full_server_side"):
                with state_lock:
                    state["mode"] = new_mode
                self.send_json(200, {"mode": new_mode})
            else:
                self.send_json(400, {"error": "Invalid mode"})

        elif parsed.path == "/api/rotate-token":
            session_id = self.get_session_id()
            with state_lock:
                if session_id in state["sessions"]:
                    state["sessions"][session_id]["csrf_token"] = secrets.token_hex(12)
            self.send_json(200, {"ok": True})

        elif parsed.path == "/api/reset":
            with state_lock:
                state["balance"] = 2500
                state["transactions"] = []
                state["logs"] = []
                state["last_pipeline"] = None
                for info in state["sessions"].values():
                    info["csrf_token"] = secrets.token_hex(12)
            self.send_json(200, {"ok": True})

        elif parsed.path == "/transfer":
            self.handle_transfer("POST", params)

        else:
            self.send_error(404)


class AttackerHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        body = ATTACKER_HTML.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    bank_server = ReusableHTTPServer(("127.0.0.1", 8001), BankHandler)
    attacker_server = ReusableHTTPServer(("127.0.0.1", 8002), AttackerHandler)

    t1 = threading.Thread(target=bank_server.serve_forever, daemon=True)
    t2 = threading.Thread(target=attacker_server.serve_forever, daemon=True)
    t1.start()
    t2.start()

    print("=" * 64)
    print("Server-Side CSRF 2-Tabs Demo is running!")
    print("  Tab 1 (MyBank.com):     http://localhost:8001")
    print("  Tab 2 (External site):  http://127.0.0.1:8002")
    print("Press Ctrl+C to stop.")
    print("=" * 64)

    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nStopping servers...")
        bank_server.shutdown()
        attacker_server.shutdown()


if __name__ == "__main__":
    main()
