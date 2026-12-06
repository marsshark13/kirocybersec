# MIRAGE — Adaptive Cyber Deception & Threat Intelligence Platform

> **Signal in the Noise** · *Don't just detect the threat. Make the threat reveal itself.*

MIRAGE sets fake targets — fake APIs, fake databases, fake login pages, planted bait credentials — and turns every interaction with them into high-signal threat intelligence. Real users never touch fake systems, so **any contact is an intruder**, which means near-zero false positives.

**Live demo (no login required):** https://frontend-five-gamma-48.vercel.app

---

## How It Works — Three Plain Steps

| Step | What it does | Under the hood |
|---|---|---|
| **Detected** | Every interaction with a decoy is scored for hostile intent while benign background noise (health checks, scanners) is suppressed. | Deterministic rules engine (SPOT) — zero LLM dependency, zero false-positive tuning needed |
| **Connected** | Events are correlated into a single attack with a step-by-step story and an interactive **Attack Map** separating what was *caught on camera* from what is *our best guess*. | Behavioural correlation engine + React Flow graph with observed/inferred edge provenance |
| **Responded** | Fake targets mutate automatically (new lures, banners, tarpits) under whitelisted non-destructive policies — with a full audit trail. Human analysts approve every AI recommendation before anything executes. | Adaptive Deception Engine + evidence-grounded AI investigator (human-in-the-loop) |

### The AI Investigator (evidence-grounded, never hallucinates)

The "Ask the AI detective" button runs a real OpenAI tool-calling loop (gpt-4o-mini): the model **must** query incident telemetry through five structured tools before writing its report. A grounding validator then strips any citation that doesn't match a real recorded event — fabricated evidence is rejected, not displayed. If no LLM key is configured (or the call fails), it silently falls back to a deterministic investigator, so the demo never breaks.

---

## Quick Demo Script (~4 minutes)

1. Open the dashboard — no sign-in (Public Demo Mode).
2. Click **"Simulate an attack"** → pick a scenario. Watch events stream into **"Just happened"** with Detected → Connected → Responded per event.
3. Open the raised attack → read **"What happened, step by step"** (caught on camera vs. best guess).
4. Click **"Ask the AI detective"** → the report cites only real recorded evidence.
5. Open the **Attack Map** — attacker → fake target → stolen bait → their goal, left to right. Click any line to see the evidence behind it.
6. Approve a **"Suggested next move"** — human-in-the-loop, live.
7. Run **"Check for false alarms"** — a full scanner-noise scenario produces **zero** alerts. That's the signal-in-noise promise.

---

## Tech Stack & Tools

**Backend**
- **FastAPI** (Python) — REST API + interactive OpenAPI docs
- **SQLAlchemy 2** (ORM) with **PostgreSQL** in production / SQLite in dev
- **Pydantic 2 + pydantic-settings** — schemas and environment-driven configuration
- **PyJWT** — operator authentication and RBAC (admin / analyst / demo roles)
- **Server-Sent Events (SSE)** — real-time event streaming to the dashboard
- **httpx** — OpenAI-compatible LLM tool-calling for the AI investigator
- **Pytest** — 14 automated tests covering API, detection, correlation, deception, and end-to-end flows

**Frontend**
- **Next.js 15** (App Router) + **TypeScript**
- **Tailwind CSS** — dark SOC console design system
- **React Flow (@xyflow/react)** — the interactive Attack Map with observed/inferred edge styling
- **lucide-react** icons, EventSource for live SSE consumption

**Detection & Intelligence**
- Deterministic rules engine (SPOT) — recon / SQLi / brute-force / lateral-movement / canary scoring with noise suppression
- Behavioural correlation engine — attack-chain reconstruction with observed vs. inferred provenance
- Evidence-grounded AI investigator — OpenAI tool-calling (gpt-4o-mini) + grounding validator + deterministic fallback
- Adaptive Deception Engine — policy-driven decoy mutation with audit trails

**Deception Surface**
- Custom decoy endpoints (`/decoy/*`) — fake APIs, databases, identity portals
- Synthetic bait credentials — API keys, DB passwords, cloud IAM lures
- **OpenCanary** ingestion adapter — standard honeypot sensor integration

**Infrastructure**
- **Docker** (non-root container) + **docker-compose** (full local stack)
- **Railway** — backend hosting + managed PostgreSQL, auto-deploy on push
- **Vercel** — frontend hosting
- **GitHub** — source control, CI-ready

---

## Architecture

```
frontend/          Next.js 15 + Tailwind + React Flow (Vercel)
  src/components/  MirageDashboard (3 plain tabs: Attacks / Attack Map / Fake Targets),
                   IncidentDrawer (attack story + AI report), BehaviouralGraph,
                   LivePipelineFeed (SSE realtime)
backend/           FastAPI + SQLAlchemy 2 + JWT (Railway, Docker)
  app/services/    detection (SPOT), correlation, deception engine, simulator,
                   investigator (LLM tool-calling + deterministic fallback),
                   collector (OpenCanary adapter), canaries, audit
  /decoy/*         the live trap endpoints — probe them and you become telemetry
  /api/v1/*        incidents, events (SSE stream), assets, canaries, policies,
                   simulations, auth, audit-logs
PostgreSQL         Railway managed database (auto-seeded on startup)
```

**Real-time pipeline:** the backend broadcasts every event over SSE; the frontend's Live Pipeline feed shows each event flowing through Detection → Correlation → Response in near real time.

---

## Run It Locally

### Backend
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```
The backend auto-creates `mirage_local.db`, seeds decoy assets, bait credentials, deception policies, and a demo baseline. Interactive API docs: `http://localhost:8000/docs`

### Frontend
```powershell
cd frontend
npm install
npm run dev
```
Open `http://localhost:3000` — no login required. Set `NEXT_PUBLIC_API_URL` in `frontend/.env` to point at a remote backend.

### Tests
```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v    # 14 tests
```

### Docker Compose (PostgreSQL + backend + frontend)
```bash
docker compose up --build
```

---

## Configuration

All configuration is environment-driven (`backend/.env`, see `.env.example`):

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | PostgreSQL connection (SQLite default is dev-only — blocked in production) |
| `APP_ENV=production` | Enables fail-fast guards: refuses to boot on dev secrets, SQLite, or wildcard CORS |
| `SECRET_KEY` / `SENSOR_API_KEY` | JWT signing / decoy ingestion auth — must be set in production |
| `PUBLIC_DEMO_MODE=true` | Open access mode: read/write access without sign-in, full audit logging |
| `LLM_PROVIDER` / `LLM_API_KEY` / `LLM_MODEL` | Enables the real-LLM investigator (any OpenAI-compatible endpoint via `LLM_BASE_URL`) |
| `CORS_ORIGINS` | Exact frontend origin(s) — wildcard `*` is blocked in production |

---

## Deployment

- **Frontend:** Vercel (`frontend/` root), `NEXT_PUBLIC_API_URL` → backend URL
- **Backend:** Railway (deploys `backend/Dockerfile`, non-root container) + Railway PostgreSQL
- **Also supported:** Render Blueprint (`render.yaml`), docker-compose

Health check: `GET /api/v1/health` reports database dialect, detection engine, and AI provider mode.

---

## Safety & Security Guardrails

- All deceptive assets and bait credentials (`mrg_canary_*`, `AKIAMIRAGECANARY*`) are **strictly synthetic** — nothing real is ever at risk.
- Telemetry is tagged by origin: `simulated_scenario` vs live `/decoy/*` sensor hits (`decoy_sensor`) vs `opencanary`.
- Adaptive deception mutates only internal decoy configurations under whitelisted non-destructive policies.
- AI recommendations are advisory-only until approved by a human, and every decision is audit-logged.
- The AI investigator's citations are machine-validated against recorded telemetry; fabricated references are stripped.
