# Gmail Guard — Zero-Trust Prompt-Injection Firewall

Real-time indirect prompt-injection firewall for Gmail built with **React + Vite + Tailwind CSS** (`frontend/`), **Python 3.11 + FastAPI** (`backend/`), **`protectai/deberta-v3-base-prompt-injection`**, and **Supabase** (Auth, Postgres with RLS, Vault, and Realtime).

## Key Features
- **Privacy-First Architecture**: Streams raw emails and attachments in memory from Gmail API (`format="raw"`). Never stores raw email bodies or full attachments in Postgres—only SHA-256 `content_hash`, risk scores, signal breakdowns, and redacted previews
- **Encrypted OAuth Tokens**: Stores Google OAuth `provider_refresh_token` encrypted inside **Supabase Vault** via `SECURITY DEFINER` RPCs restricted to `service_role`.
- **Dual-View Content & Document Extractors** (`backend/app/extractors.py`):
  - **HTML**: Separates human-visible HTML from stealth hidden content (`display:none`, `visibility:hidden`, `opacity:0`, `aria-hidden`, `hidden`, off-screen CSS, leaf-evaluated `font-size <= 2px` / white-on-white CSS, HTML comments, zero-width Unicode).
  - **PDF (`PyMuPDF`)**: Extracts white/near-white text, `< 2pt` text, and unclipped off-page coordinates (`INFINITE_RECT`).
  - **DOCX (`python-docx`)**: Extracts `w:vanish` hidden runs, `< 2pt` / white text, and `word/comments.xml`.
  - **Link & Pixel Firewall**: Flags `javascript:` URIs, domain mismatches, exfil query params, and 1x1 exfiltration tracking pixels.
- **Hybrid DeBERTa-v3 + Rule Scanner** (`backend/app/scanner.py`): Combines Tier 0 regex rules, batched DeBERTa-v3 inference, DMARC/DKIM/SPF sender trust (`0.1–0.5`), transactional disclaimer false-positive guard, and OWASP LLM01 tactic tagging.
- **Gmail Auto-Labeling & 4s Poller** (`backend/app/poller.py`): Syncs via `users.history.list` with parallel raw message fetching/labeling, per-thread Gmail service connection reuse, and `AI-Guard/Blocked` + `AI-Guard/Suspicious` labels in Gmail.
- **Low-Latency API & UI** (`backend/app/main.py`, `frontend/src/App.jsx`): GZip response compression, parallel Supabase + Gmail detail fetching, TTL response caching, and client-side folder/message stale-while-revalidate caching.
- **Gmail-Style 3-Pane Web UI** (`frontend/`):
  - **Safe View (Sanitized)** (`<iframe sandbox="">`) vs. **X-Ray View (AI Context)**
  - **AI Agent Sandbox (`Simulate AI Reader`)** comparing raw unprotected context vs. `/api/v1/email/{id}/sanitized`
  - **Attack Lab**: One-click live test presets (`poisoned_pdf`, `hidden_html`, `benign_control`)
  - **Audit Chain**: Tamper-evident SHA-256 hash chain verified client-side via Web Crypto
  - **Agent API Keys (`gg_live_...`)**: Read-only sanitized email endpoint for external AI agents

---

## ML Model Download URLs (Not Included in Repo)
Model weights are **not committed to Git** and are downloaded automatically from Hugging Face on first startup, or can be pre-downloaded manually:

- **Model Page**: https://huggingface.co/protectai/deberta-v3-base-prompt-injection
- **Model Files (Browse / Direct Download)**: https://huggingface.co/protectai/deberta-v3-base-prompt-injection/tree/main
  - Weights (`model.safetensors`): https://huggingface.co/protectai/deberta-v3-base-prompt-injection/resolve/main/model.safetensors
  - Config (`config.json`): https://huggingface.co/protectai/deberta-v3-base-prompt-injection/resolve/main/config.json
  - Tokenizer Config (`tokenizer_config.json`): https://huggingface.co/protectai/deberta-v3-base-prompt-injection/resolve/main/tokenizer_config.json
  - SentencePiece Model (`spm.model`): https://huggingface.co/protectai/deberta-v3-base-prompt-injection/resolve/main/spm.model

To pre-download the model into your local Hugging Face cache before starting the server:
```bash
python -c "from transformers import AutoTokenizer, AutoModelForSequenceClassification; AutoTokenizer.from_pretrained('protectai/deberta-v3-base-prompt-injection'); AutoModelForSequenceClassification.from_pretrained('protectai/deberta-v3-base-prompt-injection')"
```

---

## Setup & Running Locally

### 1. Backend (`backend/`)
Copy `backend/.env.example` to `backend/.env` and fill in your credentials:
```env
SUPABASE_URL=https://your-project.supabase.co
SUPABASE_SERVICE_ROLE_KEY=your-service-role-or-sb_secret-key
GOOGLE_CLIENT_ID=your-google-client-id.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=your-google-client-secret
```
Install & run with Python 3.11:
```bash
cd backend
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --port 8000
```

### 2. Frontend (`frontend/`)
Copy `frontend/.env.example` to `frontend/.env` and fill in your Supabase public credentials:
```env
VITE_SUPABASE_URL=https://your-project.supabase.co
VITE_SUPABASE_ANON_KEY=your-anon-or-sb_publishable-key
VITE_API_URL=http://localhost:8000
```
Install & run:
```bash
cd frontend
npm install
npm run dev -- --port 5173
```
Open `http://localhost:5173` and sign in with **Continue with Google**.
