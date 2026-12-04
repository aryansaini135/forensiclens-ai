# ForensicLens AI

**ForensicLens AI** is a full-stack digital forensics and tamper-triage web application built for an **AI for Forensic Science** course project. It combines deterministic cryptographic integrity verification, image EXIF/Error Level Analysis (ELA) heuristics, linguistic/log tamper-indicator scoring, and a chain-of-custody evidence locker—with **zero external paid API keys required**.

---

## 1. What the Project Does

Digital forensic investigators routinely need to answer three questions before trusting an artifact:
1. **Integrity:** Has this file or text changed since acquisition? *(Solved via SHA-256 hashing & verification)*
2. **Image Provenance:** Does an image show signs of editing software, AI generation tags, spoofed file extensions, missing camera EXIF, or localized JPEG recompression anomalies? *(Solved via Magic-Byte, EXIF, and 4x4 ELA heuristics)*
3. **Text / Log Authenticity:** Does a system log, email, or witness statement contain anti-forensic log-wiping commands, invisible Unicode spoofing, mixed-script homoglyphs, out-of-order timestamps, or coercion/phishing markers? *(Solved via weighted heuristic scoring)*

### Key Features
- **Forensic Case Evidence Locker (`/api/cases`)**: Create, search, verify, and delete evidence records (`evidence_id`, `case_number`, `evidence_type`, `notes`, `sha256_hash`) persisted in SQLite.
- **Image Forensic Analyzer (`/api/analyze/image`)**:
  - Computes SHA-256 and verifies against an optional expected hash.
  - Compares binary magic bytes (JPEG, PNG, WEBP, GIF, BMP, TIFF) against the file extension.
  - Extracts EXIF tags (`Make`, `Model`, `DateTimeOriginal`, `DateTime`, `Software`) and PNG metadata chunks (`Parameters`, `Comment`) to flag editing tools (Photoshop, GIMP, Canva) or AI generators (Stable Diffusion, Midjourney, ComfyUI).
  - Performs lightweight **Error Level Analysis (ELA)** by re-saving the image in memory at JPEG quality 90 and measuring regional 4×4 pixel residual ratios.
- **Text & Log Forensic Analyzer (`/api/analyze/text`)**:
  - Computes UTF-8 SHA-256 and verifies against an optional expected hash.
  - Flags zero-width Unicode characters (`\u200b`, `\ufeff`, etc.) and Latin+Cyrillic homoglyph tokens.
  - Detects anti-forensic commands (`wevtutil cl`, `rm -rf /var/log`), explicit forgery keywords (`backdated`, `fabricated`), social-engineering/phishing cues, malformed/regressing ISO timestamps, Base64 payloads, and AI template placeholders.
  - Produces an explainable **Risk Score (0–100)**, **Authenticity Score (`100 - risk_score`)**, **Risk Level**, and itemized findings.

---

## 2. How Frontend and Backend Connect

```text
+-----------------------------------+         HTTPS / REST (JSON + Multipart)         +------------------------------------+
|        React + Vite Frontend      | ----------------------------------------------> |      FastAPI + Uvicorn Backend     |
|        (/frontend, port 5173)     |                                                 |       (/backend, port 8000)        |
|                                   | <---------------------------------------------- |                                    |
|  - Reads VITE_API_URL env var     |   CORS enabled for all origins (allow "*")      |  - GET  /health                    |
|  - Fallback: http://127.0.0.1:8000|                                                 |  - POST /api/analyze/image         |
|  - Web Crypto client-side SHA-256 |                                                 |  - POST /api/analyze/text          |
+-----------------------------------+                                                 |  - CRUD /api/cases (+ verify)      |
                                                                                      |  - SQLite (forensic_lens.db)       |
                                                                                      +------------------------------------+
```

- All API calls live in [`frontend/src/api/client.js`](frontend/src/api/client.js), which reads `import.meta.env.VITE_API_URL` and falls back to `http://127.0.0.1:8000`.
- On load, the header calls `GET /health` to display live backend connectivity and version status.
- FastAPI enables `CORSMiddleware` with `allow_origins=["*"]` so local Vite dev servers and hosted Vercel frontends can talk to the backend without CORS blocks.

---

## 3. Repository Structure

```text
.
├── backend/
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py                  # FastAPI routes, CORS, /health, lifespan DB init
│   │   ├── schemas.py               # Pydantic request/response models
│   │   ├── database.py              # SQLite persistence & starter demo cases
│   │   └── services/
│   │       ├── __init__.py
│   │       ├── hashing.py           # SHA-256 calculation & comparison
│   │       ├── image_forensics.py   # Magic bytes, EXIF/PNG tags, ELA-lite metrics
│   │       └── text_forensics.py    # Unicode, tamper, timestamp, fraud & entropy checks
│   ├── tests/
│   │   ├── __init__.py
│   │   └── test_api.py              # Automated pytest + FastAPI TestClient suite
│   ├── .python-version              # Pins Python 3.12.8 for Render
│   ├── requirements.txt
│   ├── .env.example
│   └── .gitignore
├── frontend/
│   ├── public/
│   │   └── favicon.svg
│   ├── src/
│   │   ├── api/client.js            # REST client using VITE_API_URL
│   │   ├── components/
│   │   │   ├── Header.jsx           # App bar + /health indicator
│   │   │   ├── AnalyzerPanel.jsx    # Image & Text forensic submission UI
│   │   │   ├── AnalysisReport.jsx   # Scores, SHA-256 badge, findings, EXIF/ELA tables
│   │   │   └── CaseLocker.jsx       # Create, search, verify, delete case evidence
│   │   ├── utils/crypto.js          # Browser Web Crypto SHA-256 helper
│   │   ├── App.jsx
│   │   ├── main.jsx
│   │   └── index.css
│   ├── index.html
│   ├── package.json
│   ├── vite.config.js
│   ├── vercel.json                  # Vercel SPA rewrite configuration
│   ├── .env.example
│   └── .gitignore
├── render.yaml                      # Render Blueprint for one-click backend deploy
├── .gitignore
└── README.md
```

---

## 4. API Endpoints Reference

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Returns backend health status, service name, version, and UTC timestamp |
| `GET` | `/api/cases` | Lists stored forensic case items (supports `?search=...`) |
| `POST` | `/api/cases` | Creates a new forensic case evidence item |
| `GET` | `/api/cases/{id}` | Fetches a single case item by numeric ID |
| `DELETE` | `/api/cases/{id}` | Deletes a case item |
| `POST` | `/api/cases/{id}/verify-file` | Verifies an uploaded file's SHA-256 against the stored hash |
| `POST` | `/api/cases/{id}/verify-text` | Verifies submitted text's SHA-256 against the stored hash |
| `POST` | `/api/analyze/image` | Runs magic-byte, EXIF, ELA, and SHA-256 analysis on an uploaded image |
| `POST` | `/api/analyze/text` | Runs tamper-indicator, Unicode, timestamp, and SHA-256 analysis on text |

Interactive Swagger documentation is automatically available at `http://127.0.0.1:8000/docs` when the backend is running.

---

## 5. Running Locally

### Prerequisites
- **Python 3.10+** (with `pip`)
- **Node.js 18+** (with `npm`)

If Python or Node.js are not installed yet on Windows, you can install them via `winget` in PowerShell (then open a new terminal so `PATH` refreshes):
```powershell
winget install -e --id Python.Python.3.12
winget install -e --id OpenJS.NodeJS.LTS
```

### Step 1: Start the Backend (`/backend`)

**Windows PowerShell:**
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

**macOS / Linux:**
```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Verify the backend is running by visiting `http://127.0.0.1:8000/health` or `http://127.0.0.1:8000/docs`.

Run the automated backend tests:
```bash
cd backend
pytest -v
```

### Step 2: Start the Frontend (`/frontend`)

In a second terminal:
```bash
cd frontend
npm install
npm run dev
```

Open the URL printed by Vite (typically `http://localhost:5173`).  
If your backend is running on a different port or host, copy `frontend/.env.example` to `frontend/.env` and set:
```env
VITE_API_URL=http://127.0.0.1:8000
```

---

## 6. Viva Explanation Guide (Quick Summary)

If asked in a course viva how the system works:
1. **Why deterministic heuristics instead of a black-box LLM?**  
   In forensic science, findings must be **reproducible, auditable, and explainable in court**. Every point added to `risk_score` maps to an explicit finding (`score_impact` + `evidence_snippet`), and the code runs offline with zero API keys.
2. **How does SHA-256 protect chain of custody?**  
   Any 1-bit change in an image or log produces a completely different 64-character hex digest. The backend compares the computed digest against the expected digest or stored case record.
3. **What is Error Level Analysis (ELA) doing in `image_forensics.py`?**  
   Pillow re-compresses the image in memory as a JPEG at quality 90 and computes `ImageChops.difference`. Comparing pixel residuals across a 4×4 grid reveals if one region has much higher recompression error than the rest (a classic splicing cue).
4. **What does `text_forensics.py` inspect?**  
   It scores invisible Unicode zero-width characters, mixed Latin/Cyrillic homoglyphs, anti-forensic log-clearing commands, chronological timestamp regressions, coercion/phishing cues, Base64 blobs, and Shannon entropy.

---

## 7. Deploying to Production (Render + Vercel)

### Deploy Backend on Render
This repository includes both [`render.yaml`](render.yaml) (for Blueprint deploys) and [`backend/.python-version`](backend/.python-version) (`3.12.8`).

**Option A — Render Blueprint (`render.yaml`):**
1. Push this repository to GitHub.
2. Sign in to [Render](https://render.com), click **New + -> Blueprint**, and select your GitHub repository.
3. Render automatically reads `render.yaml` (`rootDir: backend`, `buildCommand: pip install -r requirements.txt`, `startCommand: uvicorn app.main:app --host 0.0.0.0 --port $PORT`, `healthCheckPath: /health`).

**Option B — Manual Render Web Service:**
1. Click **New + -> Web Service** and connect your GitHub repository.
2. Configure:
   - **Root Directory:** `backend`
   - **Runtime:** `Python 3`
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
   - **Health Check Path:** `/health`
3. *(Optional)* Add an environment variable `DB_PATH=/tmp/forensic_lens.db` (or attach a Render Disk if you want SQLite persistence across restarts).
4. Deploy and copy your live Render URL, e.g. `https://forensiclens-api.onrender.com`. Verify `https://forensiclens-api.onrender.com/health` returns `{"status":"ok",...}`.

### Deploy Frontend on Vercel
[`frontend/vercel.json`](frontend/vercel.json) is preconfigured for Vite SPA routing.
1. Sign in to [Vercel](https://vercel.com) and click **Add New... -> Project**.
2. Import the same GitHub repository and configure:
   - **Root Directory:** `frontend`
   - **Framework Preset:** `Vite`
   - **Build Command:** `npm run build`
   - **Output Directory:** `dist`
3. Under **Environment Variables**, add:
   - **Name:** `VITE_API_URL`
   - **Value:** `https://forensiclens-api.onrender.com` *(your live Render URL, no trailing slash)*
4. Click **Deploy**. Once live, open the Vercel URL and verify the header badge shows **Backend Online** and displays your Render API URL.
