"""
SIP Cyber Attack Demonstration Lab — Unified Educational Web Application
========================================================================
Starts one coordinated web application combining:
  - Main Portal & 11 browser-based HTML labs:   http://localhost:8000
  - Live CSRF 2-Tab Lab (Client / SameSite):    http://localhost:8001  &  http://127.0.0.1:8002
  - Live CSRF 2-Tab Lab (Server-Side Defense):  http://localhost:8003  &  http://127.0.0.1:8004
  - Built-in Instructor Guides, Attack Glossary, and optional Gemini AI Tutor
    (Interactions API, gemini-4-hydrogen).

Usage:
    python app.py
    python app.py --port 8000 --no-browser
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import mimetypes
import os
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser
import xml.etree.ElementTree as ET
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
WORD_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"

GEMINI_MODEL = "gemini-4-hydrogen"
GEMINI_FALLBACK_MODELS = ["gemini-4-hydrogen", "gemini-3.5-flash-lite"]
GEMINI_INTERACTIONS_URL = "https://generativelanguage.googleapis.com/v1/interactions"

try:
    from google import genai as google_genai  # type: ignore

    HAS_GENAI_SDK = True
except Exception:
    google_genai = None
    HAS_GENAI_SDK = False


class ReusableHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


# ---------------------------------------------------------------------------
# Catalog of all 13 demonstrations (matching the exact workspace layout)
# ---------------------------------------------------------------------------
DEMO_CATALOG: list[dict[str, Any]] = [
    {
        "id": "sqli",
        "title": "SQL Injection (SQLi)",
        "subtitle": "CampusPortal — Auth Bypass, UNION & Blind SQLi",
        "category": "web",
        "category_label": "Web & Injection",
        "kind": "html",
        "path": "demo_SQLI/sqli_security_lab.html",
        "guide": "demo_SQLI/instructie.docx",
        "badge": "OWASP A03",
        "modes": 3,
        "two_tab": False,
        "color": "blue",
        "summary": (
            "Demonstrate how unsafe SQL string concatenation leads to authentication bypass, "
            "UNION-based data exfiltration, and database inspection—and compare naive blacklists "
            "against Prepared Statements."
        ),
        "highlights": [
            "3 modes: String Concatenation, Naive Blacklist, Prepared Statements",
            "Live SQL query visualizer with syntax highlighting",
            "Auth Bypass, UNION extraction & live database inspection",
        ],
        "tags": ["SQL", "OWASP A03", "Prepared Statements", "Database"],
    },
    {
        "id": "cmdi",
        "title": "Command Injection (CMDi)",
        "subtitle": "OS Shell Injection — In-Band, Quote Breakout & Blind",
        "category": "web",
        "category_label": "Web & Injection",
        "kind": "html",
        "path": "demo_CI/cmdi_security_lab.html",
        "guide": "demo_CI/instructie.docx",
        "badge": "OWASP A03",
        "modes": 3,
        "two_tab": False,
        "color": "blue",
        "summary": (
            "Show what happens when untrusted user input reaches a Linux shell (shell=True): "
            "command chaining, blacklist bypasses (${IFS}, wildcards), and Blind CMDi with OOB exfiltration."
        ),
        "highlights": [
            "3 modes: shell=True, Naive Blacklist, shell=False + Allowlist",
            "In-Band Ping, Quote Breakout in grep & Blind sleep/OOB",
            "Live Shell Visualizer, Terminal Trace & virtual filesystem",
        ],
        "tags": ["OS Shell", "Blacklist Bypass", "OOB", "Allowlist"],
    },
    {
        "id": "xxe",
        "title": "XML External Entity (XXE)",
        "subtitle": "File Leaks, Cloud SSRF, Blind OOB & Billion Laughs",
        "category": "web",
        "category_label": "Web & Injection",
        "kind": "html",
        "path": "demo_XXE/xxe_security_lab.html",
        "guide": "demo_XXE/instructie.docx",
        "badge": "OWASP A05",
        "modes": 3,
        "two_tab": False,
        "color": "purple",
        "summary": (
            "Make visible how a misconfigured XML parser enables local file disclosure (/etc/passwd), "
            "cloud metadata SSRF, Blind OOB exfiltration, and memory exhaustion (XML Bomb)."
        ),
        "highlights": [
            "3 modes: Vulnerable Parser, External Entities Off, DTD Fully Blocked",
            "6 presets including Blind XXE OOB & Billion Laughs XML Bomb",
            "Secure parser code examples for Python, Java, .NET, and PHP",
        ],
        "tags": ["XML", "DTD", "SSRF", "Billion Laughs"],
    },
    {
        "id": "xss-pro",
        "title": "Stored XSS & CSS Injection (Pro)",
        "subtitle": "TechForum Simulator — Cookie Theft, DOM & CSP Defense",
        "category": "web",
        "category_label": "Web & Injection",
        "kind": "html",
        "path": "demo_CSS/techforum_xss_demo.html",
        "guide": "demo_CSS/instructie_techforum.docx",
        "badge": "2-Tab Sync",
        "modes": 3,
        "two_tab": True,
        "color": "rose",
        "summary": (
            "Full 2-tab forum simulator (User vs. Admin) with live localStorage synchronization, "
            "6 attack presets for Stored XSS & CSS Injection, and OWASP output encoding."
        ),
        "highlights": [
            "3 modes: innerHTML, Half Fix (Blacklist), Secure (OWASP)",
            "Realistic 2-tab live sync via localStorage (User & Admin)",
            "Attacker server captures stolen session cookies in real time",
        ],
        "tags": ["Stored XSS", "CSS Injection", "Output Encoding", "2-Tab"],
    },
    {
        "id": "xss-basic",
        "title": "Stored XSS — TechForum Basic",
        "subtitle": "Classic 2-Tab Stored XSS Introductory Demo",
        "category": "web",
        "category_label": "Web & Injection",
        "kind": "html",
        "path": "demo_CSS/forum.html",
        "guide": "demo_CSS/instructie_forum.docx",
        "badge": "2-Tab Basic",
        "modes": 2,
        "two_tab": True,
        "color": "rose",
        "summary": (
            "Clean introductory forum demo to illustrate the core principle of Stored Cross-Site "
            "Scripting and session cookie theft across two browser tabs in just two minutes."
        ),
        "highlights": [
            "Compact 2-tab setup (Regular User vs. Admin)",
            "Instant toggle between Vulnerable and Secure rendering",
            "Ready-to-use XSS payload presets for classroom walkthroughs",
        ],
        "tags": ["Stored XSS", "Cookie Theft", "Intro Demo", "2-Tab"],
    },
    {
        "id": "csrf-sim",
        "title": "CSRF — Single-Screen Browser Simulator",
        "subtitle": "MyBank.com vs. Free-Prizes.com + Cookie Jar",
        "category": "csrf",
        "category_label": "Session & CSRF",
        "kind": "html",
        "path": "demo_CSRF/csrf_demo.html",
        "guide": "demo_CSRF/instructie.docx",
        "badge": "1-Screen Lab",
        "modes": 3,
        "two_tab": False,
        "color": "amber",
        "summary": (
            "Simulates two browser tabs and the Browser Cookie Jar on a single projector-friendly screen: "
            "watch an unrelated page secretly transfer funds and test CSRF Tokens and SameSite=Strict."
        ),
        "highlights": [
            "3 modes: Vulnerable, CSRF Token, SameSite=Strict",
            "Visual Browser Cookie Jar & live HTTP traffic inspector",
            "Ideal for introducing CSRF on a single classroom screen",
        ],
        "tags": ["CSRF", "Cookie Jar", "SameSite", "CSRF Token"],
    },
    {
        "id": "csrf-2tabs",
        "title": "CSRF — Live 2-Tab Lab (Client & SameSite)",
        "subtitle": "Real Cross-Site HTTP Requests (localhost:8001 ↔ 127.0.0.1:8002)",
        "category": "csrf",
        "category_label": "Session & CSRF",
        "kind": "live_csrf",
        "bank_port_offset": 1,
        "attacker_port_offset": 2,
        "guide": "demo_CSRF/instructie.docx",
        "badge": "Live Server",
        "modes": 3,
        "two_tab": True,
        "color": "amber",
        "summary": (
            "Real client-server setup across two separate browser origins! Show students live in "
            "DevTools (F12 → Network & Cookies) how browsers automatically attach HttpOnly cookies cross-site."
        ),
        "highlights": [
            "2 real HTTP servers (MyBank.com + Free-Prizes.com)",
            "Hidden POST iframe attack & 0-click <img> GET attack",
            "Compare SameSite=None, CSRF Token, and SameSite=Strict live",
        ],
        "tags": ["CSRF", "Live HTTP", "DevTools", "SameSite"],
    },
    {
        "id": "csrf-serverside",
        "title": "CSRF — Live Server-Side Validation Pipeline",
        "subtitle": "OWASP Defense-in-Depth (localhost:8003 ↔ 127.0.0.1:8004)",
        "category": "csrf",
        "category_label": "Session & CSRF",
        "kind": "live_csrf",
        "bank_port_offset": 3,
        "attacker_port_offset": 4,
        "guide": "demo_CSRF_serverside/instructie.docx",
        "badge": "Live Server",
        "modes": 3,
        "two_tab": True,
        "color": "amber",
        "summary": (
            "In-depth 2-tab server-side lab where the cookie intentionally remains SameSite=None so "
            "students can inspect the 4-step server validation pipeline (POST, Sec-Fetch-Site, Origin & Token)."
        ),
        "highlights": [
            "Live 4-step Server-Side Validation Pipeline & Session Store",
            "Test cross-site POST, forged token, <img> GET & token rotation",
            "Side-by-side Python code comparison: Vulnerable vs. OWASP Secure",
        ],
        "tags": ["CSRF", "Sec-Fetch-Site", "Origin", "Synchronizer Token"],
    },
    {
        "id": "arp",
        "title": "ARP Spoofing & MitM Lab",
        "subtitle": "Layer-2 Cache Poisoning, TLS & Dynamic ARP Inspection",
        "category": "network",
        "category_label": "Network & Protocol",
        "kind": "html",
        "path": "demo_arp_spoofing_attack/arp_spoofing_demo.html",
        "guide": "demo_arp_spoofing_attack/instructie.docx",
        "badge": "OSI Layer 2",
        "modes": 3,
        "two_tab": False,
        "color": "cyan",
        "summary": (
            "Visualize a Man-in-the-Middle attack on a local network using forged ARP replies, "
            "inspect live ARP caches, and compare HTTP, HTTPS/TLS, and Switch DAI."
        ),
        "highlights": [
            "3 modes: Vulnerable (HTTP), Defense-in-Depth (TLS), Secure (DAI + Snooping)",
            "Animated SVG network topology with live packet flows",
            "Live ARP caches, DHCP Snooping Binding Table & Packet Inspector",
        ],
        "tags": ["ARP", "MitM", "DAI", "OSI Layer 2"],
    },
    {
        "id": "dhcp",
        "title": "DHCP Starvation & Rogue Server",
        "subtitle": "IP Pool Exhaustion (DoS), CHADDR Spoofing & DHCP Snooping",
        "category": "network",
        "category_label": "Network & Protocol",
        "kind": "html",
        "path": "demo_DHCP_starvation_attack/dhcp_starvation_demo.html",
        "guide": "demo_DHCP_starvation_attack/instructie.docx",
        "badge": "OSI Layer 2/3",
        "modes": 3,
        "two_tab": False,
        "color": "cyan",
        "summary": (
            "Follow DORA packets and starvation floods across a 5-node topology, watch the 16-IP pool "
            "exhaust (APIPA DoS), and see how CHADDR spoofing bypasses basic Port Security."
        ),
        "highlights": [
            "3 modes: Standard Switch, Port Security Only, DHCP Snooping + Rate Limit",
            "Live 4×4 IP pool grid, utilization meter & Student Laptop test",
            "Also demonstrates a Rogue DHCP Server takeover after exhaustion",
        ],
        "tags": ["DHCP", "DORA", "Port Security", "DHCP Snooping"],
    },
    {
        "id": "dns",
        "title": "DNS Spoofing & Cache Poisoning",
        "subtitle": "UDP DNS Redirect, Phishing Server, HTTPS/HSTS & DNSSEC",
        "category": "network",
        "category_label": "Network & Protocol",
        "kind": "html",
        "path": "demo_DNS_spoofing_attack/dns_spoofing_demo.html",
        "guide": "demo_DNS_spoofing_attack/instructie.docx",
        "badge": "Protocol",
        "modes": 3,
        "two_tab": False,
        "color": "cyan",
        "summary": (
            "Demonstrate how a forged DNS reply redirects traffic to an attacker server, how "
            "HTTPS/TLS certificate checks protect users, and how DNSSEC + DoH/DoT stop spoofing."
        ),
        "highlights": [
            "3 modes: UDP DNS + HTTP, UDP DNS + HTTPS/HSTS, DNSSEC + DoH/DoT",
            "Interactive SVG topology with normal resolution & cache poisoning",
            "Live Resolver Cache, DNSSEC Chain of Trust & 3 payload presets",
        ],
        "tags": ["DNS", "Cache Poisoning", "DNSSEC", "DoH/DoT"],
    },
    {
        "id": "krack",
        "title": "KRACK — Key Reinstallation Attack",
        "subtitle": "WPA2 4-Way Handshake Nonce Reset, XOR Keystream & CVE-2017-13082",
        "category": "crypto",
        "category_label": "Crypto & Wireless",
        "kind": "html",
        "path": "demo_reinstallation_attack/krack_security_lab.html",
        "guide": "demo_reinstallation_attack/instructie.docx",
        "badge": "WPA2 / Crypto",
        "modes": 3,
        "two_tab": False,
        "color": "emerald",
        "summary": (
            "Show how a protocol flaw in the WPA2 4-Way Handshake forces a nonce reset, allowing "
            "byte-by-byte traffic decryption without ever cracking the Wi-Fi passphrase."
        ),
        "highlights": [
            "3 modes: Unpatched WPA2, Strong 64-char Passphrase (still fails!), WPA3 / Patched",
            "Live byte-by-byte XOR Keystream Visualizer & All-Zero Key Bug",
            "Client State Machine, Key Memory & real wpa_supplicant C patch",
        ],
        "tags": ["KRACK", "WPA2", "Nonce Reuse", "XOR"],
    },
    {
        "id": "replay",
        "title": "Replay Attack Security Lab",
        "subtitle": "Bank API HMAC, Pass-the-Hash & 433 MHz Smart Lock",
        "category": "crypto",
        "category_label": "Crypto & Wireless",
        "kind": "html",
        "path": "demo_replay_attack/replay_security_lab.html",
        "guide": "demo_replay_attack/instructie.docx",
        "badge": "Auth & Crypto",
        "modes": 3,
        "two_tab": False,
        "color": "emerald",
        "summary": (
            "Prove that encryption or HMAC alone does not prevent replaying valid packets: intercept "
            "traffic in a 3-column pipeline and test Burst Replay, virtual clock (+45s), and nonces."
        ),
        "highlights": [
            "3 modes: Vulnerable, Timestamp Only (±30s), Timestamp + Nonce/Rolling Code",
            "3 scenarios: Bank API HMAC-SHA256, Pass-the-Hash Login & 433 MHz Smart Lock",
            "Virtual clock (+45s), Burst Replay (3×) & Payload Tampering test",
        ],
        "tags": ["Replay", "Nonce", "Timestamp", "Rolling Code"],
    },
]

DEMO_BY_ID: dict[str, dict[str, Any]] = {d["id"]: d for d in DEMO_CATALOG}

# Active runtime configuration populated in main()
RUNTIME_CONFIG: dict[str, Any] = {
    "portal_port": 8000,
    "live_servers": {},  # demo_id -> {"bank_url": ..., "attacker_url": ..., "running": bool}
}


# ---------------------------------------------------------------------------
# English JSON Guides & Glossary (with .docx stdlib parser fallback)
# ---------------------------------------------------------------------------
def load_english_guides() -> dict[str, Any]:
    path = DATA_DIR / "guides_en.json"
    if path.is_file():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


def load_english_glossary() -> list[dict[str, Any]] | None:
    path = DATA_DIR / "glossary_en.json"
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return data
            if isinstance(data, dict) and isinstance(data.get("categories"), list):
                return data["categories"]
        except Exception:
            return None
    return None


def parse_docx_blocks(docx_path: Path) -> list[dict[str, Any]]:
    """Extracts structured blocks (heading/paragraph/bullet/table) from a .docx file."""
    if not docx_path.is_file():
        return []

    blocks: list[dict[str, Any]] = []
    with zipfile.ZipFile(docx_path) as zf:
        root = ET.fromstring(zf.read("word/document.xml"))

    body = root.find(f"{WORD_NS}body")
    if body is None:
        return blocks

    for child in body:
        tag = child.tag
        if tag == f"{WORD_NS}p":
            text = "".join(child.itertext()).strip()
            if not text:
                continue
            style_el = child.find(f"{WORD_NS}pPr/{WORD_NS}pStyle")
            style_val = style_el.attrib.get(f"{WORD_NS}val", "") if style_el is not None else ""
            is_bullet = child.find(f"{WORD_NS}pPr/{WORD_NS}numPr") is not None

            if style_val.lower().startswith("heading") or style_val.lower().startswith("kop") or style_val.lower() == "title":
                blocks.append({"type": "heading", "text": text})
            elif is_bullet:
                blocks.append({"type": "bullet", "text": text})
            else:
                blocks.append({"type": "paragraph", "text": text})
        elif tag == f"{WORD_NS}tbl":
            rows: list[list[str]] = []
            for tr in child.findall(f"{WORD_NS}tr"):
                row_cells: list[str] = []
                for tc in tr.findall(f"{WORD_NS}tc"):
                    cell_paras = [
                        "".join(p.itertext()).strip()
                        for p in tc.findall(f"{WORD_NS}p")
                    ]
                    row_cells.append(" ".join(cp for cp in cell_paras if cp))
                if any(row_cells):
                    rows.append(row_cells)
            if rows:
                blocks.append({"type": "table", "rows": rows})

    return blocks


def parse_attacks_glossary(docx_path: Path) -> list[dict[str, Any]]:
    """Parses attacks.docx into categorized glossary sections."""
    blocks = parse_docx_blocks(docx_path)
    categories: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None

    for b in blocks:
        if b["type"] == "table":
            continue
        txt = b["text"]
        if len(txt) > 3 and txt[0].isdigit() and ". " in txt[:5] and ":" not in txt[:20]:
            current = {"title": txt, "items": []}
            categories.append(current)
        elif ":" in txt and current is not None:
            name, desc = txt.split(":", 1)
            current["items"].append({"term": name.strip(), "description": desc.strip()})
        else:
            if current is None:
                current = {"title": "Overview", "items": []}
                categories.append(current)
            current["items"].append({"term": txt, "description": ""})

    return categories


# ---------------------------------------------------------------------------
# Gemini AI Interactions API Helper (SDK-first, stdlib REST fallback)
# ---------------------------------------------------------------------------
def _extract_output_text_from_interaction_dict(data: dict[str, Any]) -> str:
    """Matches google-genai Interaction._populate_output_helpers logic for v1 steps."""
    steps = data.get("steps")
    if not isinstance(steps, list):
        outputs = data.get("outputs")
        if isinstance(outputs, list):
            return "".join(
                item.get("text", "") for item in outputs if isinstance(item, dict) and item.get("type") == "text"
            )
        return ""

    text_parts: list[str] = []
    collecting = False
    for step in reversed(steps):
        if not isinstance(step, dict):
            continue
        step_type = step.get("type")
        if step_type == "user_input":
            break
        if step_type == "thought":
            continue
        if step_type != "model_output":
            if collecting:
                break
            continue
        content = step.get("content")
        if not isinstance(content, list):
            continue
        should_stop = False
        for item in reversed(content):
            if isinstance(item, dict) and item.get("type") == "text":
                collecting = True
                text_parts.append(item.get("text") or "")
            elif collecting:
                should_stop = True
                break
        if should_stop:
            break
    return "".join(reversed(text_parts)).strip()


def call_gemini_tutor(
    question: str,
    demo_context: dict[str, Any] | None,
    previous_interaction_id: str | None = None,
    override_api_key: str | None = None,
) -> dict[str, Any]:
    api_key = (override_api_key or "").strip() or os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise ValueError(
            "No GEMINI_API_KEY found. Set the GEMINI_API_KEY environment variable "
            "or temporarily enter a key using the settings gear icon."
        )

    context_lines = [
        "You are a knowledgeable, clear cybersecurity lecturer and lab tutor for university education (HAN Security in Practice).",
        "All demonstrations are strictly for educational and defensive purposes inside an isolated local sandbox.",
        "Provide concise, pedagogically strong explanations in English with concrete defensive controls (OWASP / Defense-in-Depth).",
        "Never provide actionable attack instructions against real external targets; keep examples strictly confined to the educational sandbox demos.",
    ]
    if demo_context:
        context_lines.append(
            f"\nCurrently active demonstration: {demo_context['title']} — {demo_context['subtitle']}."
        )
        context_lines.append(f"Category: {demo_context['category_label']} ({demo_context['badge']}).")
        context_lines.append(f"Summary: {demo_context['summary']}")
        context_lines.append("Key highlights: " + "; ".join(demo_context.get("highlights", [])))

    system_instruction = "\n".join(context_lines)

    last_err: Exception | None = None
    for model_name in GEMINI_FALLBACK_MODELS:
        if HAS_GENAI_SDK and google_genai is not None:
            try:
                client = google_genai.Client(api_key=api_key)
                kwargs: dict[str, Any] = {
                    "model": model_name,
                    "input": question,
                    "system_instruction": system_instruction,
                }
                if previous_interaction_id:
                    kwargs["previous_interaction_id"] = previous_interaction_id
                interaction = client.interactions.create(**kwargs)
                return {
                    "answer": interaction.output_text or "",
                    "interaction_id": interaction.id,
                    "model": model_name,
                    "via": "google-genai-sdk",
                }
            except Exception as err:
                last_err = err
                if "503" in str(err) or "service_unavailable" in str(err).lower() or "429" in str(err):
                    continue
                raise

        payload: dict[str, Any] = {
            "model": model_name,
            "input": question,
            "system_instruction": system_instruction,
        }
        if previous_interaction_id:
            payload["previous_interaction_id"] = previous_interaction_id

        req = urllib.request.Request(
            GEMINI_INTERACTIONS_URL,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "x-goog-api-key": api_key,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read().decode("utf-8")
                data = json.loads(raw)
            return {
                "answer": _extract_output_text_from_interaction_dict(data),
                "interaction_id": data.get("id"),
                "model": model_name,
                "via": "interactions-rest-v1",
            }
        except urllib.error.HTTPError as err:
            detail = err.read().decode("utf-8", errors="ignore")
            last_err = RuntimeError(f"Gemini API error (HTTP {err.code}): {detail[:400]}")
            if err.code in (429, 503):
                continue
            raise last_err from err
        except urllib.error.URLError as err:
            raise RuntimeError(f"Could not reach Gemini API: {err.reason}") from err

    raise last_err or RuntimeError("No Gemini model currently available.")


# ---------------------------------------------------------------------------
# Live CSRF 2-Tab Server Loader (imports existing demo scripts cleanly)
# ---------------------------------------------------------------------------
def _load_module_from_path(module_name: str, file_path: Path):
    spec = importlib.util.spec_from_file_location(module_name, str(file_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load module: {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


def start_live_csrf_servers(base_port: int) -> list[ReusableHTTPServer]:
    """Starts both live 2-tab CSRF demos on dedicated port pairs without editing original files."""
    servers: list[ReusableHTTPServer] = []

    # 1. Client/SameSite 2-Tab CSRF demo (default ports 8001 & 8002)
    p1_bank = base_port + 1
    p1_att = base_port + 2
    csrf1_path = BASE_DIR / "demo_CSRF" / "csrf_2tabs_demo.py"
    if csrf1_path.is_file():
        try:
            mod1 = _load_module_from_path("embedded_csrf_2tabs", csrf1_path)
            if p1_bank != 8001 or p1_att != 8002:
                mod1.BANK_HTML = (
                    mod1.BANK_HTML.replace("8001", str(p1_bank)).replace("8002", str(p1_att))
                )
                mod1.ATTACKER_HTML = (
                    mod1.ATTACKER_HTML.replace("8001", str(p1_bank)).replace("8002", str(p1_att))
                )
            srv_bank = ReusableHTTPServer(("127.0.0.1", p1_bank), mod1.BankHandler)
            srv_att = ReusableHTTPServer(("127.0.0.1", p1_att), mod1.AttackerHandler)
            threading.Thread(target=srv_bank.serve_forever, daemon=True).start()
            threading.Thread(target=srv_att.serve_forever, daemon=True).start()
            servers.extend([srv_bank, srv_att])
            RUNTIME_CONFIG["live_servers"]["csrf-2tabs"] = {
                "running": True,
                "bank_url": f"http://localhost:{p1_bank}",
                "attacker_url": f"http://127.0.0.1:{p1_att}",
            }
        except OSError as exc:
            RUNTIME_CONFIG["live_servers"]["csrf-2tabs"] = {
                "running": False,
                "error": str(exc),
                "bank_url": f"http://localhost:{p1_bank}",
                "attacker_url": f"http://127.0.0.1:{p1_att}",
            }

    # 2. Server-Side CSRF 2-Tab demo (default ports 8003 & 8004)
    p2_bank = base_port + 3
    p2_att = base_port + 4
    csrf2_path = BASE_DIR / "demo_CSRF_serverside" / "server_side_csrf_demo.py"
    if csrf2_path.is_file():
        try:
            mod2 = _load_module_from_path("embedded_csrf_serverside", csrf2_path)
            mod2.ALLOWED_ORIGIN = f"http://localhost:{p2_bank}"
            mod2.BANK_HTML = (
                mod2.BANK_HTML.replace("8001", str(p2_bank)).replace("8002", str(p2_att))
            )
            mod2.ATTACKER_HTML = (
                mod2.ATTACKER_HTML.replace("8001", str(p2_bank)).replace("8002", str(p2_att))
            )

            orig_handle_transfer = mod2.BankHandler.handle_transfer

            def patched_handle_transfer(self, method, params):
                orig_write = self.wfile.write

                def rewrite_write(data: bytes):
                    if isinstance(data, (bytes, bytearray)) and b"http://localhost:8001" in data:
                        data = data.replace(
                            b"http://localhost:8001", f"http://localhost:{p2_bank}".encode("utf-8")
                        )
                    return orig_write(data)

                self.wfile.write = rewrite_write
                try:
                    return orig_handle_transfer(self, method, params)
                finally:
                    self.wfile.write = orig_write

            mod2.BankHandler.handle_transfer = patched_handle_transfer

            srv_bank2 = ReusableHTTPServer(("127.0.0.1", p2_bank), mod2.BankHandler)
            srv_att2 = ReusableHTTPServer(("127.0.0.1", p2_att), mod2.AttackerHandler)
            threading.Thread(target=srv_bank2.serve_forever, daemon=True).start()
            threading.Thread(target=srv_att2.serve_forever, daemon=True).start()
            servers.extend([srv_bank2, srv_att2])
            RUNTIME_CONFIG["live_servers"]["csrf-serverside"] = {
                "running": True,
                "bank_url": f"http://localhost:{p2_bank}",
                "attacker_url": f"http://127.0.0.1:{p2_att}",
            }
        except OSError as exc:
            RUNTIME_CONFIG["live_servers"]["csrf-serverside"] = {
                "running": False,
                "error": str(exc),
                "bank_url": f"http://localhost:{p2_bank}",
                "attacker_url": f"http://127.0.0.1:{p2_att}",
            }

    return servers


# ---------------------------------------------------------------------------
# Main Portal HTTP Request Handler
# ---------------------------------------------------------------------------
class PortalHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return  # Keep console clean during lectures

    def _send_json(self, code: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, file_path: Path) -> None:
        if not file_path.is_file():
            self.send_error(404, "File not found")
            return
        mime, _ = mimetypes.guess_type(str(file_path))
        content_type = mime or "application/octet-stream"
        if content_type.startswith("text/") or content_type in ("application/javascript", "application/json"):
            content_type += "; charset=utf-8"
        data = file_path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(data)

    def _build_enriched_catalog(self) -> list[dict[str, Any]]:
        enriched = []
        for item in DEMO_CATALOG:
            entry = dict(item)
            if item["kind"] == "html":
                entry["url"] = f"/demos/{item['path']}"
            elif item["kind"] == "live_csrf":
                info = RUNTIME_CONFIG["live_servers"].get(item["id"], {})
                entry["live"] = info
                entry["bank_url"] = info.get("bank_url")
                entry["attacker_url"] = info.get("attacker_url")
            enriched.append(entry)
        return enriched

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = unquote(parsed.path)

        if path in ("/", "/index.html"):
            self._send_file(BASE_DIR / "index.html")
            return

        if path in ("/portal.css", "/portal.js"):
            self._send_file(BASE_DIR / path.lstrip("/"))
            return

        if path == "/api/status":
            self._send_json(
                200,
                {
                    "ok": True,
                    "portal_port": RUNTIME_CONFIG["portal_port"],
                    "demos": self._build_enriched_catalog(),
                    "live_servers": RUNTIME_CONFIG["live_servers"],
                    "gemini": {
                        "configured": bool(os.environ.get("GEMINI_API_KEY", "").strip()),
                        "model": GEMINI_MODEL,
                        "sdk_installed": HAS_GENAI_SDK,
                    },
                },
            )
            return

        if path == "/api/glossary":
            glossary = load_english_glossary()
            if glossary is None:
                glossary = parse_attacks_glossary(BASE_DIR / "attacks.docx")
            self._send_json(200, {"categories": glossary})
            return

        if path.startswith("/api/guide/"):
            demo_id = path[len("/api/guide/"):].strip("/")
            demo = DEMO_BY_ID.get(demo_id)
            if not demo:
                self._send_json(404, {"error": "Demo not found"})
                return
            guides_en = load_english_guides()
            if demo_id in guides_en:
                entry = guides_en[demo_id]
                self._send_json(
                    200,
                    {
                        "id": demo_id,
                        "title": demo["title"],
                        "source": entry.get("source", demo.get("guide")),
                        "blocks": entry.get("blocks", []),
                    },
                )
                return
            guide_rel = demo.get("guide")
            blocks = parse_docx_blocks(BASE_DIR / guide_rel) if guide_rel else []
            self._send_json(
                200,
                {
                    "id": demo_id,
                    "title": demo["title"],
                    "source": guide_rel,
                    "blocks": blocks,
                },
            )
            return

        if path.startswith("/demos/"):
            rel = path[len("/demos/"):]
            target = (BASE_DIR / rel).resolve()
            try:
                target.relative_to(BASE_DIR)
            except ValueError:
                self.send_error(403, "Access denied")
                return
            if target.suffix.lower() not in (".html", ".css", ".js", ".svg", ".png", ".jpg", ".gif", ".ico", ".json"):
                self.send_error(403, "File type not allowed via /demos/")
                return
            self._send_file(target)
            return

        self.send_error(404, "Route not found")

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path != "/api/ai/ask":
            self.send_error(404, "Route not found")
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(min(length, 64_000)).decode("utf-8", errors="ignore")
            body = json.loads(raw) if raw else {}
        except Exception:
            self._send_json(400, {"error": "Invalid JSON payload"})
            return

        question = str(body.get("question", "")).strip()
        if not question:
            self._send_json(400, {"error": "Please enter a question first."})
            return

        demo_id = body.get("demo_id")
        demo_ctx = DEMO_BY_ID.get(demo_id) if isinstance(demo_id, str) else None
        prev_id = body.get("previous_interaction_id")
        override_key = body.get("api_key")

        try:
            result = call_gemini_tutor(
                question=question,
                demo_context=demo_ctx,
                previous_interaction_id=prev_id if isinstance(prev_id, str) and prev_id else None,
                override_api_key=override_key if isinstance(override_key, str) else None,
            )
            self._send_json(200, result)
        except ValueError as err:
            self._send_json(400, {"error": str(err)})
        except Exception as err:
            self._send_json(502, {"error": str(err)})


def main() -> None:
    parser = argparse.ArgumentParser(description="SIP Cyber Attack Demonstration Lab — Unified Portal")
    parser.add_argument("--port", type=int, default=8000, help="Main portal port (default: 8000)")
    parser.add_argument("--no-browser", action="store_true", help="Do not automatically open the browser")
    args = parser.parse_args()

    RUNTIME_CONFIG["portal_port"] = args.port
    live_servers = start_live_csrf_servers(args.port)

    portal_server = ReusableHTTPServer(("127.0.0.1", args.port), PortalHandler)
    portal_thread = threading.Thread(target=portal_server.serve_forever, daemon=True)
    portal_thread.start()

    portal_url = f"http://localhost:{args.port}"
    print("=" * 72)
    print("  SIP Cyber Attack Demonstration Lab — Unified Web Application")
    print("=" * 72)
    print(f"  Main Portal (Landing Page):   {portal_url}")
    c1 = RUNTIME_CONFIG["live_servers"].get("csrf-2tabs", {})
    c2 = RUNTIME_CONFIG["live_servers"].get("csrf-serverside", {})
    if c1.get("running"):
        print(f"  CSRF 2-Tab (Client/SameSite): {c1['bank_url']}  <->  {c1['attacker_url']}")
    if c2.get("running"):
        print(f"  CSRF 2-Tab (Server-Side):     {c2['bank_url']}  <->  {c2['attacker_url']}")
    ai_status = "Active (GEMINI_API_KEY detected)" if os.environ.get("GEMINI_API_KEY") else "Optional (set GEMINI_API_KEY)"
    print(f"  Gemini AI Tutor:              {ai_status} [{GEMINI_MODEL}]")
    print("-" * 72)
    print("  Press Ctrl+C to cleanly stop all servers.")
    print("=" * 72)

    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(portal_url)).start()

    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nStopping all servers...")
        portal_server.shutdown()
        for srv in live_servers:
            srv.shutdown()


if __name__ == "__main__":
    main()
