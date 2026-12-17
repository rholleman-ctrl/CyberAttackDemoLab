# SIP Cyber Attack Demonstration Lab

One unified educational web application with a central landing page for all 13 browser-oriented cybersecurity demonstrations in this workspace.

## Quick Start

1. Double-click **`start_demo_lab.bat`**, or run in a terminal:
   ```powershell
   python app.py
   ```
2. The portal opens automatically at **`http://localhost:8000`**.

> Zero `pip install` required: `app.py` runs completely on the Python 3 standard library.

## What `app.py` Starts

| Component | Address | Description |
|---|---|---|
| **Main Portal & 11 HTML Labs** | `http://localhost:8000` | Landing page with category filters, live search, integrated lab workspace, English instructor guides, attack glossary, and Gemini AI Tutor |
| **CSRF Live 2-Tab (Client / SameSite)** | `http://localhost:8001` ↔ `http://127.0.0.1:8002` | Real cross-site 2-tab demo (`demo_CSRF/csrf_2tabs_demo.py`) |
| **CSRF Live 2-Tab (Server-Side)** | `http://localhost:8003` ↔ `http://127.0.0.1:8004` | Real server-side validation pipeline (`demo_CSRF_serverside/server_side_csrf_demo.py`) |

## Gemini AI Teaching Assistant (Optional)

The built-in **Gemini AI Tutor** uses `gemini-4-hydrogen` (with automatic fallback to `gemini-3.5-flash-lite`) via the Gemini Interactions API (`v1`):
- If the `GEMINI_API_KEY` environment variable is set, the AI assistant works out of the box.
- Optionally install the official SDK with `pip install -r requirements.txt` (`google-genai>=3.8.0`); otherwise `app.py` seamlessly uses the REST Interactions v1 endpoint.
- You can also enter a temporary session API key via the gear icon (`⚙`) inside the AI Tutor drawer.
