/* =========================================================================
   SIP Cyber Attack Demonstration Lab — Unified Portal Controller
   ========================================================================= */

const FALLBACK_DEMOS = [
  {
    id: "sqli",
    title: "SQL Injection (SQLi)",
    subtitle: "CampusPortal — Auth Bypass, UNION & Blind SQLi",
    category: "web",
    category_label: "Web & Injection",
    kind: "html",
    path: "demo_SQLI/sqli_security_lab.html",
    url: "demo_SQLI/sqli_security_lab.html",
    guide: "demo_SQLI/instructie.docx",
    badge: "OWASP A03",
    modes: 3,
    two_tab: false,
    color: "blue",
    summary:
      "Demonstrate how unsafe SQL string concatenation leads to authentication bypass, UNION-based data exfiltration, and database inspection—and compare naive blacklists against Prepared Statements.",
    highlights: [
      "3 modes: String Concatenation, Naive Blacklist, Prepared Statements",
      "Live SQL query visualizer with syntax highlighting",
      "Auth Bypass, UNION extraction & live database inspection",
    ],
    tags: ["SQL", "OWASP A03", "Prepared Statements", "Database"],
  },
  {
    id: "cmdi",
    title: "Command Injection (CMDi)",
    subtitle: "OS Shell Injection — In-Band, Quote Breakout & Blind",
    category: "web",
    category_label: "Web & Injection",
    kind: "html",
    path: "demo_CI/cmdi_security_lab.html",
    url: "demo_CI/cmdi_security_lab.html",
    guide: "demo_CI/instructie.docx",
    badge: "OWASP A03",
    modes: 3,
    two_tab: false,
    color: "blue",
    summary:
      "Show what happens when untrusted user input reaches a Linux shell (shell=True): command chaining, blacklist bypasses (${IFS}, wildcards), and Blind CMDi with OOB exfiltration.",
    highlights: [
      "3 modes: shell=True, Naive Blacklist, shell=False + Allowlist",
      "In-Band Ping, Quote Breakout in grep & Blind sleep/OOB",
      "Live Shell Visualizer, Terminal Trace & virtual filesystem",
    ],
    tags: ["OS Shell", "Blacklist Bypass", "OOB", "Allowlist"],
  },
  {
    id: "xxe",
    title: "XML External Entity (XXE)",
    subtitle: "File Leaks, Cloud SSRF, Blind OOB & Billion Laughs",
    category: "web",
    category_label: "Web & Injection",
    kind: "html",
    path: "demo_XXE/xxe_security_lab.html",
    url: "demo_XXE/xxe_security_lab.html",
    guide: "demo_XXE/instructie.docx",
    badge: "OWASP A05",
    modes: 3,
    two_tab: false,
    color: "purple",
    summary:
      "Make visible how a misconfigured XML parser enables local file disclosure (/etc/passwd), cloud metadata SSRF, Blind OOB exfiltration, and memory exhaustion (XML Bomb).",
    highlights: [
      "3 modes: Vulnerable Parser, External Entities Off, DTD Fully Blocked",
      "6 presets including Blind XXE OOB & Billion Laughs XML Bomb",
      "Secure parser code examples for Python, Java, .NET, and PHP",
    ],
    tags: ["XML", "DTD", "SSRF", "Billion Laughs"],
  },
  {
    id: "xss-pro",
    title: "Stored XSS & CSS Injection (Pro)",
    subtitle: "TechForum Simulator — Cookie Theft, DOM & CSP Defense",
    category: "web",
    category_label: "Web & Injection",
    kind: "html",
    path: "demo_CSS/techforum_xss_demo.html",
    url: "demo_CSS/techforum_xss_demo.html",
    guide: "demo_CSS/instructie_techforum.docx",
    badge: "2-Tab Sync",
    modes: 3,
    two_tab: true,
    color: "rose",
    summary:
      "Full 2-tab forum simulator (User vs. Admin) with live localStorage synchronization, 6 attack presets for Stored XSS & CSS Injection, and OWASP output encoding.",
    highlights: [
      "3 modes: innerHTML, Half Fix (Blacklist), Secure (OWASP)",
      "Realistic 2-tab live sync via localStorage (User & Admin)",
      "Attacker server captures stolen session cookies in real time",
    ],
    tags: ["Stored XSS", "CSS Injection", "Output Encoding", "2-Tab"],
  },
  {
    id: "xss-basic",
    title: "Stored XSS — TechForum Basic",
    subtitle: "Classic 2-Tab Stored XSS Introductory Demo",
    category: "web",
    category_label: "Web & Injection",
    kind: "html",
    path: "demo_CSS/forum.html",
    url: "demo_CSS/forum.html",
    guide: "demo_CSS/instructie_forum.docx",
    badge: "2-Tab Basic",
    modes: 2,
    two_tab: true,
    color: "rose",
    summary:
      "Clean introductory forum demo to illustrate the core principle of Stored Cross-Site Scripting and session cookie theft across two browser tabs in just two minutes.",
    highlights: [
      "Compact 2-tab setup (Regular User vs. Admin)",
      "Instant toggle between Vulnerable and Secure rendering",
      "Ready-to-use XSS payload presets for classroom walkthroughs",
    ],
    tags: ["Stored XSS", "Cookie Theft", "Intro Demo", "2-Tab"],
  },
  {
    id: "csrf-sim",
    title: "CSRF — Single-Screen Browser Simulator",
    subtitle: "MyBank.com vs. Free-Prizes.com + Cookie Jar",
    category: "csrf",
    category_label: "Session & CSRF",
    kind: "html",
    path: "demo_CSRF/csrf_demo.html",
    url: "demo_CSRF/csrf_demo.html",
    guide: "demo_CSRF/instructie.docx",
    badge: "1-Screen Lab",
    modes: 3,
    two_tab: false,
    color: "amber",
    summary:
      "Simulates two browser tabs and the Browser Cookie Jar on a single projector-friendly screen: watch an unrelated page secretly transfer funds and test CSRF Tokens and SameSite=Strict.",
    highlights: [
      "3 modes: Vulnerable, CSRF Token, SameSite=Strict",
      "Visual Browser Cookie Jar & live HTTP traffic inspector",
      "Ideal for introducing CSRF on a single classroom screen",
    ],
    tags: ["CSRF", "Cookie Jar", "SameSite", "CSRF Token"],
  },
  {
    id: "csrf-2tabs",
    title: "CSRF — Live 2-Tab Lab (Client & SameSite)",
    subtitle: "Real Cross-Site HTTP Requests (localhost:8001 ↔ 127.0.0.1:8002)",
    category: "csrf",
    category_label: "Session & CSRF",
    kind: "live_csrf",
    bank_url: "http://localhost:8001",
    attacker_url: "http://127.0.0.1:8002",
    guide: "demo_CSRF/instructie.docx",
    badge: "Live Server",
    modes: 3,
    two_tab: true,
    color: "amber",
    summary:
      "Real client-server setup across two separate browser origins! Show students live in DevTools (F12 → Network & Cookies) how browsers automatically attach HttpOnly cookies cross-site.",
    highlights: [
      "2 real HTTP servers (MyBank.com + Free-Prizes.com)",
      "Hidden POST iframe attack & 0-click <img> GET attack",
      "Compare SameSite=None, CSRF Token, and SameSite=Strict live",
    ],
    tags: ["CSRF", "Live HTTP", "DevTools", "SameSite"],
  },
  {
    id: "csrf-serverside",
    title: "CSRF — Live Server-Side Validation Pipeline",
    subtitle: "OWASP Defense-in-Depth (localhost:8003 ↔ 127.0.0.1:8004)",
    category: "csrf",
    category_label: "Session & CSRF",
    kind: "live_csrf",
    bank_url: "http://localhost:8003",
    attacker_url: "http://127.0.0.1:8004",
    guide: "demo_CSRF_serverside/instructie.docx",
    badge: "Live Server",
    modes: 3,
    two_tab: true,
    color: "amber",
    summary:
      "In-depth 2-tab server-side lab where the cookie intentionally remains SameSite=None so students can inspect the 4-step server validation pipeline (POST, Sec-Fetch-Site, Origin & Token).",
    highlights: [
      "Live 4-step Server-Side Validation Pipeline & Session Store",
      "Test cross-site POST, forged token, <img> GET & token rotation",
      "Side-by-side Python code comparison: Vulnerable vs. OWASP Secure",
    ],
    tags: ["CSRF", "Sec-Fetch-Site", "Origin", "Synchronizer Token"],
  },
  {
    id: "arp",
    title: "ARP Spoofing & MitM Lab",
    subtitle: "Layer-2 Cache Poisoning, TLS & Dynamic ARP Inspection",
    category: "network",
    category_label: "Network & Protocol",
    kind: "html",
    path: "demo_arp_spoofing_attack/arp_spoofing_demo.html",
    url: "demo_arp_spoofing_attack/arp_spoofing_demo.html",
    guide: "demo_arp_spoofing_attack/instructie.docx",
    badge: "OSI Layer 2",
    modes: 3,
    two_tab: false,
    color: "cyan",
    summary:
      "Visualize a Man-in-the-Middle attack on a local network using forged ARP replies, inspect live ARP caches, and compare HTTP, HTTPS/TLS, and Switch DAI.",
    highlights: [
      "3 modes: Vulnerable (HTTP), Defense-in-Depth (TLS), Secure (DAI + Snooping)",
      "Animated SVG network topology with live packet flows",
      "Live ARP caches, DHCP Snooping Binding Table & Packet Inspector",
    ],
    tags: ["ARP", "MitM", "DAI", "OSI Layer 2"],
  },
  {
    id: "dhcp",
    title: "DHCP Starvation & Rogue Server",
    subtitle: "IP Pool Exhaustion (DoS), CHADDR Spoofing & DHCP Snooping",
    category: "network",
    category_label: "Network & Protocol",
    kind: "html",
    path: "demo_DHCP_starvation_attack/dhcp_starvation_demo.html",
    url: "demo_DHCP_starvation_attack/dhcp_starvation_demo.html",
    guide: "demo_DHCP_starvation_attack/instructie.docx",
    badge: "OSI Layer 2/3",
    modes: 3,
    two_tab: false,
    color: "cyan",
    summary:
      "Follow DORA packets and starvation floods across a 5-node topology, watch the 16-IP pool exhaust (APIPA DoS), and see how CHADDR spoofing bypasses basic Port Security.",
    highlights: [
      "3 modes: Standard Switch, Port Security Only, DHCP Snooping + Rate Limit",
      "Live 4×4 IP pool grid, utilization meter & Student Laptop test",
      "Also demonstrates a Rogue DHCP Server takeover after exhaustion",
    ],
    tags: ["DHCP", "DORA", "Port Security", "DHCP Snooping"],
  },
  {
    id: "dns",
    title: "DNS Spoofing & Cache Poisoning",
    subtitle: "UDP DNS Redirect, Phishing Server, HTTPS/HSTS & DNSSEC",
    category: "network",
    category_label: "Network & Protocol",
    kind: "html",
    path: "demo_DNS_spoofing_attack/dns_spoofing_demo.html",
    url: "demo_DNS_spoofing_attack/dns_spoofing_demo.html",
    guide: "demo_DNS_spoofing_attack/instructie.docx",
    badge: "Protocol",
    modes: 3,
    two_tab: false,
    color: "cyan",
    summary:
      "Demonstrate how a forged DNS reply redirects traffic to an attacker server, how HTTPS/TLS certificate checks protect users, and how DNSSEC + DoH/DoT stop spoofing.",
    highlights: [
      "3 modes: UDP DNS + HTTP, UDP DNS + HTTPS/HSTS, DNSSEC + DoH/DoT",
      "Interactive SVG topology with normal resolution & cache poisoning",
      "Live Resolver Cache, DNSSEC Chain of Trust & 3 payload presets",
    ],
    tags: ["DNS", "Cache Poisoning", "DNSSEC", "DoH/DoT"],
  },
  {
    id: "krack",
    title: "KRACK — Key Reinstallation Attack",
    subtitle: "WPA2 4-Way Handshake Nonce Reset, XOR Keystream & CVE-2017-13082",
    category: "crypto",
    category_label: "Crypto & Wireless",
    kind: "html",
    path: "demo_reinstallation_attack/krack_security_lab.html",
    url: "demo_reinstallation_attack/krack_security_lab.html",
    guide: "demo_reinstallation_attack/instructie.docx",
    badge: "WPA2 / Crypto",
    modes: 3,
    two_tab: false,
    color: "emerald",
    summary:
      "Show how a protocol flaw in the WPA2 4-Way Handshake forces a nonce reset, allowing byte-by-byte traffic decryption without ever cracking the Wi-Fi passphrase.",
    highlights: [
      "3 modes: Unpatched WPA2, Strong 64-char Passphrase (still fails!), WPA3 / Patched",
      "Live byte-by-byte XOR Keystream Visualizer & All-Zero Key Bug",
      "Client State Machine, Key Memory & real wpa_supplicant C patch",
    ],
    tags: ["KRACK", "WPA2", "Nonce Reuse", "XOR"],
  },
  {
    id: "replay",
    title: "Replay Attack Security Lab",
    subtitle: "Bank API HMAC, Pass-the-Hash & 433 MHz Smart Lock",
    category: "crypto",
    category_label: "Crypto & Wireless",
    kind: "html",
    path: "demo_replay_attack/replay_security_lab.html",
    url: "demo_replay_attack/replay_security_lab.html",
    guide: "demo_replay_attack/instructie.docx",
    badge: "Auth & Crypto",
    modes: 3,
    two_tab: false,
    color: "emerald",
    summary:
      "Prove that encryption or HMAC alone does not prevent replaying valid packets: intercept traffic in a 3-column pipeline and test Burst Replay, virtual clock (+45s), and nonces.",
    highlights: [
      "3 modes: Vulnerable, Timestamp Only (±30s), Timestamp + Nonce/Rolling Code",
      "3 scenarios: Bank API HMAC-SHA256, Pass-the-Hash Login & 433 MHz Smart Lock",
      "Virtual clock (+45s), Burst Replay (3×) & Payload Tampering test",
    ],
    tags: ["Replay", "Nonce", "Timestamp", "Rolling Code"],
  },
];

// Clean domain-specific SVG icons
const DEMO_ICONS = {
  sqli: `<svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg>`,
  cmdi: `<svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>`,
  xxe: `<svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/><line x1="14" y1="4" x2="10" y2="20"/></svg>`,
  "xss-pro": `<svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>`,
  "xss-basic": `<svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>`,
  "csrf-sim": `<svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`,
  "csrf-2tabs": `<svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="4" width="13" height="13" rx="2"/><path d="M9 20h11a2 2 0 0 0 2-2V9"/></svg>`,
  "csrf-serverside": `<svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/></svg>`,
  arp: `<svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="3" width="6" height="6" rx="1"/><rect x="16" y="3" width="6" height="6" rx="1"/><rect x="9" y="15" width="6" height="6" rx="1"/><path d="M5 9v3a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V9"/><line x1="12" y1="14" x2="12" y2="15"/></svg>`,
  dhcp: `<svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>`,
  dns: `<svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>`,
  krack: `<svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><line x1="12" y1="20" x2="12.01" y2="20"/></svg>`,
  replay: `<svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="17 1 21 5 17 9"/><path d="M3 11V9a4 4 0 0 1 4-4h14"/><polyline points="7 23 3 19 7 15"/><path d="M21 13v2a4 4 0 0 1-4 4H3"/></svg>`,
};

// =========================================================================
// APPLICATION STATE
// =========================================================================
const state = {
  demos: FALLBACK_DEMOS.slice(),
  serverOnline: false,
  geminiConfigured: false,
  geminiModel: "gemini-4-hydrogen",
  selectedCategory: "all",
  searchQuery: "",
  activeDemoId: null,
  guideCache: {},
  glossaryCache: null,
  ai: {
    interactionId: null,
    contextDemoId: null,
    busy: false,
    sessionApiKey: "",
  },
};

// =========================================================================
// UTILITIES
// =========================================================================
function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function showToast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => el.classList.remove("show"), 2600);
}

function getDemoById(id) {
  return state.demos.find((d) => d.id === id) || null;
}

// Safe Markdown-lite renderer for AI responses
function renderSafeMarkdown(rawText) {
  const escaped = esc(rawText || "");
  const codeBlocks = [];
  let text = escaped.replace(/```[\w-]*\n?([\s\S]*?)```/g, (_, code) => {
    const idx = codeBlocks.length;
    codeBlocks.push(`<pre>${code.trim()}</pre>`);
    return `@@CODEBLOCK_${idx}@@`;
  });

  text = text.replace(/`([^`\n]+)`/g, "<code>$1</code>");
  text = text.replace(/\*\*([^*\n]+)\*\*/g, "<strong>$1</strong>");

  const lines = text.split(/\r?\n/);
  let html = "";
  let inList = false;

  for (const line of lines) {
    const bulletMatch = line.match(/^\s*[-*•]\s+(.*)$/);
    const numMatch = line.match(/^\s*\d+\.\s+(.*)$/);
    if (bulletMatch || numMatch) {
      if (!inList) {
        html += "<ul>";
        inList = true;
      }
      html += `<li>${(bulletMatch || numMatch)[1]}</li>`;
    } else {
      if (inList) {
        html += "</ul>";
        inList = false;
      }
      if (line.trim() === "") {
        html += "<br>";
      } else {
        html += `<div>${line}</div>`;
      }
    }
  }
  if (inList) html += "</ul>";

  html = html.replace(/@@CODEBLOCK_(\d+)@@/g, (_, idx) => codeBlocks[Number(idx)] || "");
  return html;
}

// =========================================================================
// INITIALIZATION & SERVER DISCOVERY
// =========================================================================
async function initPortal() {
  bindEvents();
  populateQuickSwitcher();
  renderCards();

  if (location.protocol.startsWith("http")) {
    try {
      const res = await fetch("/api/status", { cache: "no-store" });
      if (res.ok) {
        const data = await res.json();
        state.serverOnline = true;
        if (Array.isArray(data.demos) && data.demos.length > 0) {
          state.demos = data.demos;
        }
        if (data.gemini) {
          state.geminiConfigured = Boolean(data.gemini.configured);
          state.geminiModel = data.gemini.model || "gemini-4-hydrogen";
        }
      }
    } catch {
      state.serverOnline = false;
    }
  }

  updateStatusPills();
  populateQuickSwitcher();
  renderCards();
  syncFromHash();
}

function updateStatusPills() {
  const srvPill = document.getElementById("pill-server-status");
  const aiPill = document.getElementById("pill-ai-status");
  const aiModelLabel = document.getElementById("ai-model-label");
  if (aiModelLabel) aiModelLabel.textContent = state.geminiModel;

  if (state.serverOnline) {
    const csrf1 = getDemoById("csrf-2tabs")?.live?.running;
    const csrf2 = getDemoById("csrf-serverside")?.live?.running;
    const liveCount = (csrf1 ? 1 : 0) + (csrf2 ? 1 : 0);
    srvPill.className = "status-pill pill-ok";
    srvPill.innerHTML = `<span class="dot dot-green"></span><span>Portal &amp; ${liveCount}/2 Live CSRF 2-Tab Servers Active</span>`;
  } else {
    srvPill.className = "status-pill pill-warn";
    srvPill.innerHTML = `<span class="dot dot-amber"></span><span>Static mode — run <code>python app.py</code> for Live CSRF &amp; Instructor Guides</span>`;
  }

  if (state.serverOnline && (state.geminiConfigured || state.ai.sessionApiKey)) {
    aiPill.className = "status-pill pill-ok";
    aiPill.innerHTML = `<span class="dot dot-green"></span><span>Gemini AI Tutor ready (${esc(state.geminiModel)})</span>`;
  } else if (state.serverOnline) {
    aiPill.className = "status-pill";
    aiPill.innerHTML = `<span class="dot dot-amber"></span><span>Gemini AI Tutor (set GEMINI_API_KEY)</span>`;
  } else {
    aiPill.className = "status-pill";
    aiPill.innerHTML = `<span class="dot dot-muted"></span><span>Gemini AI Tutor requires <code>python app.py</code></span>`;
  }
}

// =========================================================================
// LANDING PAGE RENDERING
// =========================================================================
function updateCategoryCounts() {
  const counts = { all: state.demos.length, web: 0, csrf: 0, network: 0, crypto: 0 };
  for (const d of state.demos) {
    if (counts[d.category] !== undefined) counts[d.category]++;
  }
  Object.entries(counts).forEach(([cat, num]) => {
    const el = document.getElementById(`count-${cat}`);
    if (el) el.textContent = String(num);
  });
  const totalEl = document.getElementById("stat-total-demos");
  if (totalEl) totalEl.textContent = `${counts.all} Interactive Demos`;
}

function getFilteredDemos() {
  const q = state.searchQuery.trim().toLowerCase();
  return state.demos.filter((d) => {
    if (state.selectedCategory !== "all" && d.category !== state.selectedCategory) {
      return false;
    }
    if (!q) return true;
    const haystack = [
      d.title,
      d.subtitle,
      d.summary,
      d.category_label,
      d.badge,
      ...(d.tags || []),
      ...(d.highlights || []),
    ]
      .join(" ")
      .toLowerCase();
    return haystack.includes(q);
  });
}

function renderCards() {
  updateCategoryCounts();
  const grid = document.getElementById("cards-grid");
  const emptyState = document.getElementById("empty-state");
  const filtered = getFilteredDemos();

  if (filtered.length === 0) {
    grid.innerHTML = "";
    document.getElementById("empty-query").textContent = state.searchQuery;
    emptyState.classList.remove("hidden");
    return;
  }

  emptyState.classList.add("hidden");
  grid.innerHTML = filtered
    .map((d) => {
      const iconSvg = DEMO_ICONS[d.id] || DEMO_ICONS.sqli;
      let livePill = "";
      if (d.kind === "live_csrf") {
        const running = Boolean(d.live && d.live.running);
        livePill = running
          ? `<span class="pill pill-live-ok">● Live</span>`
          : `<span class="pill pill-live-off">Python</span>`;
      }

      const openHref = d.kind === "html" ? d.url : d.bank_url || "#";

      return `
        <article class="demo-card" data-color="${esc(d.color || "blue")}" data-id="${esc(d.id)}">
          <div class="card-header">
            <div class="card-icon" aria-hidden="true">${iconSvg}</div>
            <div class="card-badges">
              <span class="pill pill-accent">${esc(d.badge)}</span>
              <span class="pill">${esc(d.modes)} Modes</span>
              ${livePill}
            </div>
          </div>

          <div class="card-title-group">
            <h2>${esc(d.title)}</h2>
            <div class="card-subtitle">${esc(d.subtitle)}</div>
          </div>

          <p class="card-summary">${esc(d.summary)}</p>

          <ul class="card-highlights">
            ${(d.highlights || []).map((h) => `<li><span>${esc(h)}</span></li>`).join("")}
          </ul>

          <div class="card-tags">
            ${(d.tags || []).map((t) => `<span class="tag">${esc(t)}</span>`).join("")}
          </div>

          <div class="card-actions">
            <button class="btn btn-primary btn-start" type="button" data-action="launch" data-id="${esc(d.id)}">
              ▶ Launch Demo
            </button>
            <button class="btn btn-outline btn-sm" type="button" data-action="guide" data-id="${esc(d.id)}" title="Open instructor guide">
              📖 Guide
            </button>
            <a class="btn btn-icon btn-sm" href="${esc(openHref)}" target="_blank" rel="noopener" title="Open directly in new tab">
              ↗
            </a>
          </div>
        </article>
      `;
    })
    .join("");
}

function populateQuickSwitcher() {
  const select = document.getElementById("ws-demo-select");
  if (!select) return;
  const groups = [
    { key: "web", label: "Web & Injection" },
    { key: "csrf", label: "Session & CSRF" },
    { key: "network", label: "Network & Protocol" },
    { key: "crypto", label: "Crypto & Wireless" },
  ];

  select.innerHTML = groups
    .map((g) => {
      const items = state.demos.filter((d) => d.category === g.key);
      return `<optgroup label="${esc(g.label)}">${items
        .map((d) => `<option value="${esc(d.id)}">${esc(d.title)}</option>`)
        .join("")}</optgroup>`;
    })
    .join("");

  if (state.activeDemoId) {
    select.value = state.activeDemoId;
  }
}

// =========================================================================
// WORKSPACE VIEW & NAVIGATION
// =========================================================================
function openDemo(demoId, pushHash = true) {
  const demo = getDemoById(demoId);
  if (!demo) {
    showLanding(pushHash);
    return;
  }

  state.activeDemoId = demo.id;
  if (pushHash && location.hash !== `#demo/${demo.id}`) {
    location.hash = `#demo/${demo.id}`;
  }

  document.getElementById("view-landing").classList.add("hidden");
  document.getElementById("view-workspace").classList.remove("hidden");

  const select = document.getElementById("ws-demo-select");
  select.value = demo.id;
  document.getElementById("ws-badge").textContent = `${demo.category_label} • ${demo.badge}`;

  const secondTabBtn = document.getElementById("btn-ws-second-tab");
  const newTabLink = document.getElementById("btn-ws-newtab");
  const reloadBtn = document.getElementById("btn-ws-reload");
  const iframe = document.getElementById("lab-iframe");
  const csrfDeck = document.getElementById("live-csrf-deck");

  if (demo.kind === "html") {
    csrfDeck.classList.add("hidden");
    csrfDeck.innerHTML = "";
    iframe.classList.remove("hidden");
    iframe.src = demo.url;
    newTabLink.href = demo.url;
    reloadBtn.classList.remove("hidden");

    if (demo.two_tab) {
      secondTabBtn.classList.remove("hidden");
      secondTabBtn.dataset.url = demo.url;
      secondTabBtn.querySelector("span").textContent = "Open 2nd Tab (Admin)";
    } else {
      secondTabBtn.classList.add("hidden");
    }
  } else {
    iframe.classList.add("hidden");
    iframe.src = "about:blank";
    csrfDeck.classList.remove("hidden");
    newTabLink.href = demo.bank_url || "#";
    reloadBtn.classList.add("hidden");

    secondTabBtn.classList.remove("hidden");
    secondTabBtn.dataset.url = demo.attacker_url || "#";
    secondTabBtn.querySelector("span").textContent = "Open Attacker Site";

    renderLiveCsrfDeck(demo, csrfDeck);
  }

  updateAiContext(demo);
}

function renderLiveCsrfDeck(demo, container) {
  const isRunning = Boolean(demo.live && demo.live.running);
  const bankUrl = demo.bank_url || "http://localhost:8001";
  const attackerUrl = demo.attacker_url || "http://127.0.0.1:8002";
  const isServerSide = demo.id === "csrf-serverside";

  const offlineBlock = !isRunning
    ? `
      <div class="csrf-offline-alert">
        <h3>Local Python Server Not Running Yet</h3>
        <p>This live 2-tab CSRF demonstration requires two real local HTTP servers on distinct origins (<code>${esc(bankUrl)}</code> and <code>${esc(attackerUrl)}</code>). Start the full web application from the <code>attack_demos</code> directory with:</p>
        <p style="margin-top:8px;"><code>python app.py</code> &nbsp;or double-click&nbsp; <code>start_demo_lab.bat</code></p>
      </div>
    `
    : "";

  const previewSection = isRunning
    ? `
      <div class="csrf-preview-panel">
        <div class="csrf-preview-header">
          <span><strong>Live Preview — Tab 1: MyBank.com</strong> (${esc(bankUrl)})</span>
          <span>Tip: use the two separate browser tabs above so Chrome attaches real cross-site cookies &amp; inspect F12 → Network!</span>
        </div>
        <iframe class="csrf-preview-frame" src="${esc(bankUrl)}" title="MyBank.com Live Preview"></iframe>
      </div>
    `
    : "";

  container.innerHTML = `
    <div class="csrf-deck-inner">
      ${offlineBlock}

      <div class="csrf-hero-card">
        <div>
          <h2>${esc(demo.title)}</h2>
          <p>${esc(demo.summary)}</p>
        </div>
        <div style="display:flex;flex-wrap:wrap;gap:10px;">
          <button class="btn btn-primary" type="button" id="btn-launch-both-tabs" ${isRunning ? "" : "disabled"}>
            🚀 Open Both Tabs (Tab 1 + Tab 2)
          </button>
          <button class="btn btn-outline" type="button" id="btn-deck-open-guide">
            📖 View Walkthrough
          </button>
        </div>
      </div>

      <div class="csrf-tabs-grid">
        <div class="csrf-tab-box bank-box">
          <h3>Tab 1 — Victim: MyBank.com</h3>
          <div class="csrf-url-pill">${esc(bankUrl)}</div>
          <p class="muted" style="font-size:0.85rem;">
            ${
              isServerSide
                ? "Sign in as John Doe here. The session cookie intentionally stays SameSite=None; Secure so the 4-step server-side validation pipeline can be observed in isolation."
                : "Sign in as John Doe and switch live between Vulnerable, CSRF Token, and SameSite=Strict. Open F12 → Application → Cookies."
            }
          </p>
          <div>
            <a class="btn btn-primary" href="${esc(bankUrl)}" target="_blank" rel="noopener">🏦 Open Tab 1 (MyBank.com) ↗</a>
          </div>
        </div>

        <div class="csrf-tab-box attacker-box">
          <h3>Tab 2 — Attacker: ${isServerSide ? "External-Action.demo" : "Free-Prizes.com"}</h3>
          <div class="csrf-url-pill">${esc(attackerUrl)}</div>
          <p class="muted" style="font-size:0.85rem;">
            Runs on a <strong>different origin</strong> (<code>127.0.0.1</code> vs <code>localhost</code>), so Chrome treats requests to the bank as truly <code>cross-site</code>.
          </p>
          <div>
            <a class="btn btn-amber" href="${esc(attackerUrl)}" target="_blank" rel="noopener">🎯 Open Tab 2 (Attacker Site) ↗</a>
          </div>
        </div>
      </div>

      ${previewSection}
    </div>
  `;

  const bothBtn = document.getElementById("btn-launch-both-tabs");
  if (bothBtn) {
    bothBtn.addEventListener("click", () => {
      window.open(bankUrl, "_blank", "noopener");
      const w2 = window.open(attackerUrl, "_blank", "noopener");
      if (!w2) {
        showToast("Pop-up blocked? Use the two individual Tab 1 & Tab 2 buttons.");
      } else {
        showToast("Both tabs opened!");
      }
    });
  }

  const guideBtn = document.getElementById("btn-deck-open-guide");
  if (guideBtn) {
    guideBtn.addEventListener("click", () => openGuideDrawer(demo.id));
  }
}

function showLanding(pushHash = true) {
  state.activeDemoId = null;
  if (pushHash && location.hash !== "" && location.hash !== "#/") {
    location.hash = "#/";
  }
  document.getElementById("view-workspace").classList.add("hidden");
  document.getElementById("view-landing").classList.remove("hidden");
  document.getElementById("lab-iframe").src = "about:blank";
  updateAiContext(null);
}

function syncFromHash() {
  const hash = location.hash || "";
  if (hash.startsWith("#demo/")) {
    const id = hash.slice("#demo/".length).trim();
    if (getDemoById(id)) {
      openDemo(id, false);
      return;
    }
  }
  showLanding(false);
}

// =========================================================================
// INSTRUCTOR GUIDE DRAWER
// =========================================================================
function closeAllDrawers() {
  document.getElementById("drawer-backdrop").classList.add("hidden");
  document.getElementById("drawer-guide").classList.add("hidden");
  document.getElementById("drawer-ai").classList.add("hidden");
}

async function openGuideDrawer(demoId) {
  const demo = getDemoById(demoId);
  if (!demo) return;

  closeAllDrawers();
  document.getElementById("drawer-backdrop").classList.remove("hidden");
  document.getElementById("drawer-guide").classList.remove("hidden");
  document.getElementById("guide-title").textContent = demo.title;

  const body = document.getElementById("guide-body");
  if (!state.serverOnline) {
    body.innerHTML = `
      <h3 class="guide-heading">Summary</h3>
      <p class="guide-para">${esc(demo.summary)}</p>
      <h3 class="guide-heading">Key Learning Points</h3>
      ${(demo.highlights || []).map((h) => `<p class="guide-bullet">• ${esc(h)}</p>`).join("")}
      <h3 class="guide-heading">Full Instructor Guide</h3>
      <p class="guide-para">Start the local server with <code>python app.py</code> to load the complete classroom walkthrough directly in this drawer.</p>
    `;
    return;
  }

  if (state.guideCache[demoId]) {
    renderGuideBlocks(state.guideCache[demoId], body);
    return;
  }

  body.innerHTML = `<p class="muted">Loading instructor guide...</p>`;
  try {
    const res = await fetch(`/api/guide/${encodeURIComponent(demoId)}`);
    const data = await res.json();
    state.guideCache[demoId] = data;
    renderGuideBlocks(data, body);
  } catch (err) {
    body.innerHTML = `<p class="muted">Could not load guide: ${esc(err.message)}</p>`;
  }
}

function renderGuideBlocks(data, container) {
  const blocks = data.blocks || [];
  if (blocks.length === 0) {
    container.innerHTML = `<p class="muted">No guide content available.</p>`;
    return;
  }

  const parts = blocks.map((b) => {
    if (b.type === "heading") {
      return `<h3 class="guide-heading">${esc(b.text)}</h3>`;
    }
    if (b.type === "bullet") {
      return `<p class="guide-bullet">• ${esc(b.text)}</p>`;
    }
    if (b.type === "table" && Array.isArray(b.rows) && b.rows.length > 0) {
      const [header, ...rows] = b.rows;
      return `
        <div class="guide-table-wrap">
          <table class="guide-table">
            <thead><tr>${header.map((c) => `<th>${esc(c)}</th>`).join("")}</tr></thead>
            <tbody>
              ${rows.map((r) => `<tr>${r.map((c) => `<td>${esc(c)}</td>`).join("")}</tr>`).join("")}
            </tbody>
          </table>
        </div>
      `;
    }
    return `<p class="guide-para">${esc(b.text)}</p>`;
  });

  container.innerHTML = `
    <p class="muted" style="font-size:0.75rem;margin-bottom:12px;">Source: <code>${esc(data.source || "Instructor Guide")}</code></p>
    ${parts.join("")}
  `;
}

// =========================================================================
// GEMINI AI CYBERSECURITY TUTOR DRAWER
// =========================================================================
function updateAiContext(demo) {
  const bar = document.getElementById("ai-context-bar");
  const newId = demo ? demo.id : null;
  if (state.ai.contextDemoId !== newId) {
    state.ai.contextDemoId = newId;
    state.ai.interactionId = null;
  }
  if (demo) {
    bar.innerHTML = `Active context: <strong>${esc(demo.title)}</strong> (${esc(demo.badge)})`;
  } else {
    bar.innerHTML = `Active context: <strong>General overview (${state.demos.length} labs)</strong>`;
  }
}

function openAiDrawer() {
  closeAllDrawers();
  document.getElementById("drawer-backdrop").classList.remove("hidden");
  document.getElementById("drawer-ai").classList.remove("hidden");
  updateAiContext(state.activeDemoId ? getDemoById(state.activeDemoId) : null);
  document.getElementById("ai-input").focus();
}

function appendAiMessage(role, contentHtml) {
  const box = document.getElementById("ai-messages");
  const div = document.createElement("div");
  div.className = `ai-msg ai-msg-${role}`;
  div.innerHTML = contentHtml;
  box.appendChild(div);
  box.scrollTop = box.scrollHeight;
  return div;
}

async function sendAiQuestion(question) {
  const cleanQ = (question || "").trim();
  if (!cleanQ || state.ai.busy) return;

  if (!state.serverOnline) {
    appendAiMessage(
      "error",
      "The Gemini AI Teaching Assistant runs through the local backend. Launch the app with <code>python app.py</code>."
    );
    return;
  }

  state.ai.busy = true;
  const sendBtn = document.getElementById("ai-send-btn");
  sendBtn.disabled = true;
  sendBtn.textContent = "Thinking...";

  appendAiMessage("user", esc(cleanQ));
  const pendingEl = appendAiMessage("bot", `<span class="muted">Gemini (${esc(state.geminiModel)}) is thinking...</span>`);

  try {
    const res = await fetch("/api/ai/ask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        question: cleanQ,
        demo_id: state.activeDemoId,
        previous_interaction_id: state.ai.interactionId,
        api_key: state.ai.sessionApiKey || undefined,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    state.ai.interactionId = data.interaction_id || state.ai.interactionId;
    pendingEl.innerHTML = renderSafeMarkdown(data.answer || "(No response received)");
  } catch (err) {
    pendingEl.className = "ai-msg ai-msg-error";
    pendingEl.innerHTML = `<strong>Error:</strong> ${esc(err.message)}`;
  } finally {
    state.ai.busy = false;
    sendBtn.disabled = false;
    sendBtn.textContent = "Send";
    const box = document.getElementById("ai-messages");
    box.scrollTop = box.scrollHeight;
  }
}

// =========================================================================
// ATTACK GLOSSARY MODAL
// =========================================================================
async function openGlossaryModal() {
  const modal = document.getElementById("modal-glossary");
  modal.classList.remove("hidden");
  const body = document.getElementById("glossary-body");

  if (!state.serverOnline) {
    body.innerHTML = `<p class="muted">Launch the app with <code>python app.py</code> to load the full cyber attacks glossary.</p>`;
    return;
  }

  if (!state.glossaryCache) {
    body.innerHTML = `<p class="muted">Loading attack glossary...</p>`;
    try {
      const res = await fetch("/api/glossary");
      const data = await res.json();
      state.glossaryCache = data.categories || [];
    } catch (err) {
      body.innerHTML = `<p class="muted">Could not load glossary: ${esc(err.message)}</p>`;
      return;
    }
  }
  renderGlossary("");
  document.getElementById("glossary-search").focus();
}

function renderGlossary(filterText) {
  const body = document.getElementById("glossary-body");
  const q = (filterText || "").trim().toLowerCase();
  const cats = state.glossaryCache || [];

  const rendered = cats
    .map((cat) => {
      const items = (cat.items || []).filter((it) => {
        if (!q) return true;
        return (
          cat.title.toLowerCase().includes(q) ||
          it.term.toLowerCase().includes(q) ||
          it.description.toLowerCase().includes(q)
        );
      });
      if (items.length === 0) return "";
      return `
        <section class="glossary-cat">
          <h3>${esc(cat.title)}</h3>
          <div class="glossary-grid">
            ${items
              .map(
                (it) => `
                <div class="glossary-item">
                  <strong>${esc(it.term)}</strong>
                  ${it.description ? `<span>${esc(it.description)}</span>` : ""}
                </div>
              `
              )
              .join("")}
          </div>
        </section>
      `;
    })
    .filter(Boolean)
    .join("");

  body.innerHTML = rendered || `<p class="muted">No terms found matching "${esc(filterText)}".</p>`;
}

// =========================================================================
// EVENT BINDING
// =========================================================================
function bindEvents() {
  document.getElementById("category-tabs").addEventListener("click", (e) => {
    const btn = e.target.closest(".cat-tab");
    if (!btn) return;
    state.selectedCategory = btn.dataset.category;
    document.querySelectorAll(".cat-tab").forEach((b) => {
      const active = b === btn;
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", active ? "true" : "false");
    });
    renderCards();
  });

  document.getElementById("search-input").addEventListener("input", (e) => {
    state.searchQuery = e.target.value;
    renderCards();
  });

  document.getElementById("btn-clear-search").addEventListener("click", () => {
    state.searchQuery = "";
    state.selectedCategory = "all";
    document.getElementById("search-input").value = "";
    document.querySelectorAll(".cat-tab").forEach((b) => {
      const active = b.dataset.category === "all";
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", active ? "true" : "false");
    });
    renderCards();
  });

  document.getElementById("cards-grid").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-action]");
    if (!btn) return;
    const { action, id } = btn.dataset;
    if (action === "launch") openDemo(id);
    if (action === "guide") openGuideDrawer(id);
  });

  document.getElementById("btn-back-home").addEventListener("click", () => showLanding());
  document.getElementById("ws-demo-select").addEventListener("change", (e) => {
    openDemo(e.target.value);
  });
  document.getElementById("btn-ws-guide").addEventListener("click", () => {
    if (state.activeDemoId) openGuideDrawer(state.activeDemoId);
  });
  document.getElementById("btn-ws-ai").addEventListener("click", openAiDrawer);
  document.getElementById("btn-ws-second-tab").addEventListener("click", (e) => {
    const url = e.currentTarget.dataset.url;
    if (url && url !== "#") {
      window.open(url, "_blank", "noopener");
      showToast("2nd tab opened for multi-tab demonstration!");
    }
  });
  document.getElementById("btn-ws-reload").addEventListener("click", () => {
    const iframe = document.getElementById("lab-iframe");
    if (iframe && iframe.src && iframe.src !== "about:blank") {
      iframe.src = iframe.src;
      showToast("Demonstration reloaded");
    }
  });
  document.getElementById("btn-ws-fullscreen").addEventListener("click", () => {
    if (!document.fullscreenElement) {
      document.documentElement.requestFullscreen?.().catch(() => {});
    } else {
      document.exitFullscreen?.().catch(() => {});
    }
  });

  document.getElementById("drawer-backdrop").addEventListener("click", closeAllDrawers);
  document.getElementById("btn-close-guide").addEventListener("click", closeAllDrawers);
  document.getElementById("btn-close-ai").addEventListener("click", closeAllDrawers);
  document.getElementById("btn-open-ai-landing").addEventListener("click", openAiDrawer);

  document.getElementById("btn-open-glossary").addEventListener("click", openGlossaryModal);
  document.getElementById("btn-close-glossary").addEventListener("click", () => {
    document.getElementById("modal-glossary").classList.add("hidden");
  });
  document.getElementById("modal-glossary").addEventListener("click", (e) => {
    if (e.target.id === "modal-glossary") {
      e.currentTarget.classList.add("hidden");
    }
  });
  document.getElementById("glossary-search").addEventListener("input", (e) => {
    renderGlossary(e.target.value);
  });

  document.getElementById("ai-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const input = document.getElementById("ai-input");
    const q = input.value;
    input.value = "";
    sendAiQuestion(q);
  });

  document.getElementById("ai-chips").addEventListener("click", (e) => {
    const btn = e.target.closest(".chip-btn");
    if (!btn) return;
    sendAiQuestion(btn.dataset.prompt);
  });

  document.getElementById("btn-ai-reset").addEventListener("click", () => {
    state.ai.interactionId = null;
    document.getElementById("ai-messages").innerHTML = `
      <div class="ai-msg ai-msg-bot">
        <strong>New conversation started.</strong> Ask a question about the selected demonstration or click one of the quick prompts above.
      </div>
    `;
  });

  document.getElementById("btn-ai-settings").addEventListener("click", () => {
    document.getElementById("ai-settings-panel").classList.toggle("hidden");
  });

  document.getElementById("btn-ai-save-key").addEventListener("click", () => {
    const val = document.getElementById("ai-apikey-input").value.trim();
    state.ai.sessionApiKey = val;
    document.getElementById("ai-key-status").textContent = val
      ? "Session key active (not saved to disk)."
      : "Session key cleared; using server GEMINI_API_KEY.";
    updateStatusPills();
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeAllDrawers();
      document.getElementById("modal-glossary").classList.add("hidden");
    }
  });

  window.addEventListener("hashchange", syncFromHash);
}

document.addEventListener("DOMContentLoaded", initPortal);
