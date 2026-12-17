import html
import json
import secrets
import threading
import time
from datetime import datetime
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

VALID_SESSION = "john_session_9482a"
GIF_1X1 = (
    b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!"
    b"\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00"
    b"\x00\x02\x02D\x01\x00;"
)

state_lock = threading.Lock()
state = {
    "mode": "vulnerable",  # vulnerable | csrf_token | samesite_strict
    "balance": 2500,
    "csrf_token": secrets.token_hex(12),
    "transactions": [],
    "logs": [],
}


class ReusableHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


def now_str():
    return datetime.now().strftime("%H:%M:%S")


def build_session_cookie(mode):
    if mode == "samesite_strict":
        return f"mybank_session={VALID_SESSION}; Path=/; HttpOnly; SameSite=Strict"
    return f"mybank_session={VALID_SESSION}; Path=/; HttpOnly; SameSite=None; Secure"


BANK_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Tab 1 — MyBank.com (localhost:8001)</title>
  <style>
    * { box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; }
    body { margin: 0; background: #0f172a; color: #e2e8f0; padding: 20px; }
    .container { max-width: 1050px; margin: 0 auto; }
    .banner-warn { background: #78350f; border: 1px solid #f59e0b; padding: 12px 16px; border-radius: 10px; margin-bottom: 16px; display: none; }
    .topbar { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 16px; display: flex; flex-wrap: wrap; gap: 12px; align-items: center; justify-content: space-between; margin-bottom: 18px; }
    .brand { font-size: 1.35rem; font-weight: 700; color: #38bdf8; }
    .badge { display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 0.8rem; font-weight: 600; }
    .badge-ok { background: #064e3b; color: #6ee7b7; border: 1px solid #10b981; }
    .badge-off { background: #7f1d1d; color: #fca5a5; border: 1px solid #ef4444; }
    .btn { border: none; border-radius: 8px; padding: 8px 14px; font-weight: 600; cursor: pointer; background: #334155; color: #f8fafc; transition: 0.15s; }
    .btn:hover { background: #475569; }
    .btn.active-vuln { background: #dc2626; }
    .btn.active-token { background: #2563eb; }
    .btn.active-strict { background: #059669; }
    .btn-primary { background: #0284c7; }
    .btn-primary:hover { background: #0369a1; }
    .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 18px; margin-bottom: 18px; }
    @media (max-width: 800px) { .grid { grid-template-columns: 1fr; } }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 18px; }
    h2 { margin-top: 0; font-size: 1.05rem; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.04em; }
    .saldo { font-size: 2.4rem; font-weight: 800; color: #4ade80; margin: 8px 0 14px; transition: color 0.3s; }
    .saldo.drop { color: #f87171; }
    label { display: block; font-size: 0.85rem; color: #cbd5e1; margin-top: 10px; }
    input { width: 100%; padding: 9px 11px; margin-top: 4px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; }
    table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
    th, td { text-align: left; padding: 8px; border-bottom: 1px solid #334155; }
    th { color: #94a3b8; }
    .log-entry { background: #0f172a; border-left: 4px solid #64748b; padding: 10px 12px; border-radius: 6px; margin-bottom: 10px; font-family: ui-monospace, monospace; font-size: 0.82rem; }
    .log-ok { border-left-color: #22c55e; }
    .log-attack-ok { border-left-color: #ef4444; background: #2a1215; }
    .log-blocked { border-left-color: #3b82f6; }
    .hint { font-size: 0.85rem; color: #94a3b8; margin-top: 8px; }
    code { background: #0f172a; padding: 2px 6px; border-radius: 4px; color: #38bdf8; }
  </style>
</head>
<body>
<div class="container">
  <div id="hostWarn" class="banner-warn">
    Note: open the bank via <strong>http://localhost:8001</strong> (not 127.0.0.1), otherwise Chrome will treat Tab 1 and Tab 2 as the same site!
  </div>

  <div class="topbar">
    <div>
      <div class="brand">🏦 MyBank.com <span style="font-size:0.8rem;color:#94a3b8;">(localhost:8001)</span></div>
      <div style="margin-top:6px;">
        Session cookie: <span id="authBadge" class="badge badge-off">Logged Out</span>
        <span style="margin-left:8px;font-size:0.82rem;color:#94a3b8;">Open Tab 2 at: <a href="http://127.0.0.1:8002" target="_blank" style="color:#fbbf24;">http://127.0.0.1:8002</a></span>
      </div>
    </div>
    <div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;">
      <button id="m-vulnerable" class="btn" onclick="setMode('vulnerable')">1. Vulnerable</button>
      <button id="m-csrf_token" class="btn" onclick="setMode('csrf_token')">2. CSRF Token</button>
      <button id="m-samesite_strict" class="btn" onclick="setMode('samesite_strict')">3. SameSite=Strict</button>
      <button id="btnAuth" class="btn btn-primary" onclick="toggleAuth()">Log In (John Doe)</button>
      <button class="btn" onclick="resetDemo()">Reset</button>
    </div>
  </div>

  <div class="grid">
    <div class="card">
      <h2>John Doe's Account</h2>
      <div id="saldo" class="saldo">€ 2,500</div>
      <form id="transferForm" onsubmit="doTransfer(event)">
        <label>Recipient</label>
        <input id="toInput" value="Corner Bakery" required>
        <label>Amount (€)</label>
        <input id="amountInput" type="number" value="25" min="1" required>
        <input id="csrfInput" type="hidden">
        <div id="tokenInfo" class="hint"></div>
        <button type="submit" class="btn btn-primary" style="margin-top:12px;width:100%;">Make Legitimate Transfer</button>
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

  <div class="card">
    <h2>Live HTTP &amp; Server Inspector (incoming requests to /transfer)</h2>
    <p class="hint" style="margin-top:0;">Classroom tip: press <code>F12</code> → <strong>Network</strong> in Tab 2 or <strong>Application → Cookies</strong> in Tab 1 to compare the real Chrome headers with the server log below.</p>
    <div id="logs"><div class="hint">No requests received on /transfer yet.</div></div>
  </div>
</div>

<script>
  if (!location.hostname.includes("localhost")) {
    document.getElementById("hostWarn").style.display = "block";
  }

  let lastBalance = 2500;
  let isLoggedIn = false;

  async function fetchState() {
    const res = await fetch("/api/state");
    const data = await res.json();
    isLoggedIn = data.logged_in;

    const badge = document.getElementById("authBadge");
    badge.textContent = isLoggedIn ? "Logged In (HttpOnly cookie active)" : "Logged Out (no cookie)";
    badge.className = "badge " + (isLoggedIn ? "badge-ok" : "badge-off");
    document.getElementById("btnAuth").textContent = isLoggedIn ? "Log Out" : "Log In (John Doe)";

    ["vulnerable", "csrf_token", "samesite_strict"].forEach(m => {
      const el = document.getElementById("m-" + m);
      el.className = "btn";
      if (data.mode === m) {
        if (m === "vulnerable") el.classList.add("active-vuln");
        if (m === "csrf_token") el.classList.add("active-token");
        if (m === "samesite_strict") el.classList.add("active-strict");
      }
    });

    const saldoEl = document.getElementById("saldo");
    saldoEl.textContent = "€ " + data.balance.toLocaleString("en-US");
    if (data.balance < lastBalance) {
      saldoEl.classList.add("drop");
      setTimeout(() => saldoEl.classList.remove("drop"), 1200);
    }
    lastBalance = data.balance;

    document.getElementById("csrfInput").value = data.csrf_token;
    document.getElementById("tokenInfo").innerHTML =
      data.mode === "csrf_token"
        ? `Hidden form field active: <code>csrf_token=${data.csrf_token}</code>`
        : data.mode === "samesite_strict"
        ? `Cookie set with <code>SameSite=Strict</code> (Chrome blocks cross-site cookies)`
        : `Cookie set with <code>SameSite=None; Secure</code> (vulnerable to CSRF)`;

    const txBody = document.getElementById("txBody");
    if (data.transactions.length === 0) {
      txBody.innerHTML = '<tr><td colspan="4" style="color:#64748b;">No transactions yet</td></tr>';
    } else {
      txBody.innerHTML = data.transactions.map(t => `
        <tr>
          <td>${t.time}</td>
          <td>${t.to}</td>
          <td style="color:#f87171;font-weight:700;">- € ${t.amount}</td>
          <td>${t.source}</td>
        </tr>`).join("");
    }

    const logsEl = document.getElementById("logs");
    if (data.logs.length === 0) {
      logsEl.innerHTML = '<div class="hint">No requests received on /transfer yet.</div>';
    } else {
      logsEl.innerHTML = data.logs.map(l => {
        const isCrossSite = !l.origin.includes("localhost:8001") && !l.referer.includes("localhost:8001");
        const cls = l.status === 200 ? (isCrossSite ? "log-attack-ok" : "log-ok") : "log-blocked";
        return `<div class="log-entry ${cls}">
          <strong>[${l.time}] ${l.method} ${l.path} → HTTP ${l.status}</strong><br>
          Origin: <code>${l.origin}</code> | Referer: <code>${l.referer}</code><br>
          Cookie received by server: <code>${l.cookie}</code> | CSRF token: <code>${l.token}</code><br>
          Mode: <code>${l.mode}</code> → <strong>${l.reason}</strong>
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

  async function resetDemo() {
    await fetch("/api/reset", { method: "POST" });
    document.getElementById("msg").textContent = "";
    fetchState();
  }

  async function doTransfer(e) {
    e.preventDefault();
    const body = new URLSearchParams({
      to: document.getElementById("toInput").value,
      amount: document.getElementById("amountInput").value,
      csrf_token: document.getElementById("csrfInput").value,
      ajax: "1"
    });
    const res = await fetch("/transfer", { method: "POST", body });
    const data = await res.json();
    document.getElementById("msg").textContent = data.message;
    fetchState();
  }

  fetchState();
  setInterval(fetchState, 1000);
</script>
</body>
</html>
"""

ATTACKER_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Tab 2 — Free-Prizes.com (127.0.0.1:8002)</title>
  <style>
    * { box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; }
    body { margin: 0; background: #1c1917; color: #fafaf9; padding: 24px; }
    .container { max-width: 780px; margin: 0 auto; }
    .banner-warn { background: #78350f; border: 1px solid #f59e0b; padding: 12px 16px; border-radius: 10px; margin-bottom: 16px; display: none; }
    .hero { background: linear-gradient(135deg, #991b1b, #b45309); padding: 26px; border-radius: 16px; text-align: center; margin-bottom: 20px; border: 2px solid #f59e0b; }
    .hero h1 { margin: 0 0 8px; font-size: 2rem; }
    .card { background: #292524; border: 1px solid #44403c; border-radius: 12px; padding: 18px; margin-bottom: 16px; }
    .btn-bait { background: #facc15; color: #1c1917; font-size: 1.05rem; font-weight: 800; border: none; padding: 12px 20px; border-radius: 10px; cursor: pointer; width: 100%; }
    .btn-bait:hover { background: #fde047; }
    .btn-sec { background: #44403c; color: #fafaf9; font-weight: 600; border: none; padding: 10px 16px; border-radius: 8px; cursor: pointer; width: 100%; margin-top: 8px; }
    .btn-sec:hover { background: #57534e; }
    .status { margin-top: 10px; padding: 10px; border-radius: 8px; background: #1c1917; color: #86efac; display: none; }
    details { margin-top: 12px; background: #0c0a09; padding: 10px 12px; border-radius: 8px; border: 1px solid #44403c; }
    summary { cursor: pointer; color: #fbbf24; font-weight: 600; }
    pre { overflow-x: auto; font-size: 0.82rem; color: #e7e5e4; margin: 10px 0 0; }
  </style>
</head>
<body>
<div class="container">
  <div id="hostWarn" class="banner-warn">
    Note: open this attack site via <strong>http://127.0.0.1:8002</strong> (not localhost), otherwise Chrome will not treat this as cross-site!
  </div>

  <div class="hero">
    <h1>🎉 Free-Prizes.com</h1>
    <p style="margin:0;">Unrelated website on <strong>127.0.0.1:8002</strong> — the user thinks they are entering a giveaway.</p>
  </div>

  <div class="card">
    <h2 style="margin-top:0;color:#fbbf24;">Attack 1: Hidden POST Form (stealthily in the background)</h2>
    <p>The button below sends a real <code>POST</code> request to <code>http://localhost:8001/transfer</code> via an invisible <code>&lt;iframe&gt;</code>. The user stays on this page.</p>

    <form id="csrfPostForm" action="http://localhost:8001/transfer" method="POST" target="stealth_frame">
      <input type="hidden" name="to" value="Hacker_Corp (POST)">
      <input type="hidden" name="amount" value="500">
      <button type="submit" class="btn-bait" onclick="showFakeSuccess()">🎁 Claim your €500 gift card now!</button>
    </form>
    <iframe name="stealth_frame" style="display:none;"></iframe>
    <div id="fakeOk" class="status">✅ Thank you for participating! (Now check Tab 1 or open F12 → Network!)</div>

    <form action="http://localhost:8001/transfer" method="POST" target="_blank" style="margin-top:10px;">
      <input type="hidden" name="to" value="Hacker_Corp (Direct POST)">
      <input type="hidden" name="amount" value="500">
      <button type="submit" class="btn-sec">Variant: Submit POST in a new tab (shows server response directly)</button>
    </form>

    <details>
      <summary>View hidden HTML source code of Attack 1</summary>
      <pre>&lt;form action="http://localhost:8001/transfer" method="POST" target="stealth_frame"&gt;
  &lt;input type="hidden" name="to" value="Hacker_Corp (POST)"&gt;
  &lt;input type="hidden" name="amount" value="500"&gt;
  &lt;button type="submit"&gt;Claim your €500 gift card now!&lt;/button&gt;
&lt;/form&gt;
&lt;iframe name="stealth_frame" style="display:none;"&gt;&lt;/iframe&gt;</pre>
    </details>
  </div>

  <div class="card">
    <h2 style="margin-top:0;color:#fbbf24;">Attack 2: Hidden &lt;img&gt; GET Attack (0-click principle)</h2>
    <p>If a bank allows state changes via <code>GET</code>, the victim doesn't even need to submit a form — loading an invisible image is enough.</p>
    <button class="btn-sec" onclick="triggerImgAttack()">🖼️ Inject hidden &lt;img&gt; tag (transfers €250)</button>
    <div id="imgHolder"></div>
    <div id="imgMsg" class="status">🖼️ Hidden &lt;img&gt; request fired to http://localhost:8001/transfer!</div>

    <details>
      <summary>View hidden HTML source code of Attack 2</summary>
      <pre>&lt;img src="http://localhost:8001/transfer?to=Hacker_GET&amp;amount=250&amp;format=img" width="1" height="1"&gt;</pre>
    </details>
  </div>
</div>

<script>
  if (!location.hostname.includes("127.0.0.1")) {
    document.getElementById("hostWarn").style.display = "block";
  }

  function showFakeSuccess() {
    document.getElementById("fakeOk").style.display = "block";
  }

  function triggerImgAttack() {
    const img = document.createElement("img");
    img.width = 1;
    img.height = 1;
    img.src = "http://localhost:8001/transfer?to=Hacker_GET&amount=250&format=img&nocache=" + Date.now();
    document.getElementById("imgHolder").appendChild(img);
    document.getElementById("imgMsg").style.display = "block";
  }
</script>
</body>
</html>
"""


class BankHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return  # Keep terminal output clean

    def get_session_cookie(self):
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

    def handle_transfer(self, method, params):
        to = (params.get("to", ["Unknown"])[0] or "Unknown")[:40]
        try:
            amount = max(1, int(params.get("amount", ["0"])[0]))
        except ValueError:
            amount = 0
        token = params.get("csrf_token", [""])[0]
        is_ajax = params.get("ajax", ["0"])[0] == "1"
        is_img = params.get("format", [""])[0] == "img"

        origin = self.headers.get("Origin", "(no Origin header)")
        referer = self.headers.get("Referer", "(no Referer header)")
        session = self.get_session_cookie()
        cookie_label = f"mybank_session={session}" if session else "NO COOKIE RECEIVED"
        token_label = token if token else "(missing)"

        with state_lock:
            mode = state["mode"]
            if session != VALID_SESSION:
                status = 401
                reason = (
                    "BLOCKED: No valid session cookie received "
                    "(logged out or blocked by Chrome via SameSite=Strict)."
                )
            elif mode == "csrf_token" and token != state["csrf_token"]:
                status = 403
                reason = (
                    "BLOCKED: Session cookie WAS sent by Chrome, "
                    "but the secret anti-CSRF token is missing or invalid!"
                )
            else:
                status = 200
                state["balance"] -= amount
                source = "MyBank.com" if "localhost:8001" in origin or "localhost:8001" in referer else f"EXTERNAL ({origin})"
                state["transactions"].insert(0, {
                    "time": now_str(),
                    "to": html.escape(to),
                    "amount": amount,
                    "source": html.escape(source),
                })
                reason = f"EXECUTED: €{amount} transferred to {to}!"

            state["logs"].insert(0, {
                "time": now_str(),
                "method": method,
                "path": "/transfer",
                "origin": html.escape(origin),
                "referer": html.escape(referer),
                "cookie": html.escape(cookie_label),
                "token": html.escape(token_label),
                "mode": mode,
                "status": status,
                "reason": html.escape(reason),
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
                f"<html><body style='font-family:sans-serif;padding:24px;'>"
                f"<h2>MyBank.com — HTTP {status}</h2>"
                f"<p>{html.escape(reason)}</p>"
                f"<p><a href='http://localhost:8001'>Back to MyBank.com</a></p>"
                f"</body></html>"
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
            logged_in = self.get_session_cookie() == VALID_SESSION
            with state_lock:
                payload = {
                    "logged_in": logged_in,
                    "mode": state["mode"],
                    "balance": state["balance"],
                    "csrf_token": state["csrf_token"],
                    "transactions": state["transactions"],
                    "logs": state["logs"],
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
            with state_lock:
                cookie_val = build_session_cookie(state["mode"])
            self.send_json(200, {"ok": True}, [("Set-Cookie", cookie_val)])

        elif parsed.path == "/api/logout":
            self.send_json(
                200,
                {"ok": True},
                [("Set-Cookie", "mybank_session=; Path=/; Max-Age=0; HttpOnly")],
            )

        elif parsed.path == "/api/mode":
            new_mode = params.get("mode", ["vulnerable"])[0]
            if new_mode in ("vulnerable", "csrf_token", "samesite_strict"):
                with state_lock:
                    state["mode"] = new_mode
                    extra = []
                    if self.get_session_cookie() == VALID_SESSION:
                        extra.append(("Set-Cookie", build_session_cookie(new_mode)))
                self.send_json(200, {"mode": new_mode}, extra)
            else:
                self.send_json(400, {"error": "Invalid mode"})

        elif parsed.path == "/api/reset":
            with state_lock:
                state["balance"] = 2500
                state["transactions"] = []
                state["logs"] = []
                state["csrf_token"] = secrets.token_hex(12)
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

    print("=" * 60)
    print("CSRF 2-Tabs Demo is running!")
    print("  Tab 1 (MyBank):      http://localhost:8001")
    print("  Tab 2 (Free-Prizes): http://127.0.0.1:8002")
    print("Press Ctrl+C to stop.")
    print("=" * 60)

    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nStopping servers...")
        bank_server.shutdown()
        attacker_server.shutdown()


if __name__ == "__main__":
    main()
