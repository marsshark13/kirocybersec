# MIRAGE — Adaptive Cyber Deception & Threat Intelligence Platform

> **Signal in the Noise** · *Don't just detect the threat. Make the threat reveal itself.*

MIRAGE creates controlled deceptive environments (simulated APIs, databases, identity portals, synthetic canary credentials, and an OpenCanary ingestion adapter) that turn suspicious attacker interactions into high-signal security intelligence.

---

## Core Capabilities

- **SPOT:** Deterministic threat detection engine (zero LLM dependency) scoring reconnaissance, SQL/path probing, brute-force attempts, lateral asset hopping, and canary triggers while suppressing benign background noise.
- **UNDERSTAND:** Behavioural Correlation Engine & Interactive **React Flow Behavioural Intelligence Graph** separating **Observed Telemetry** (solid cyan edges) from **Inferred Relationships** (dashed purple edges), plus chronological **Attack Story Reconstruction** and an evidence-grounded **AI Threat Investigator** (with structured tool calling and deterministic fallback).
- **RESPOND:** Policy-driven **Adaptive Deception Engine** that dynamically mutates decoy lures, banners, routes, and tarpits with full before/after audit trails, alongside human-in-the-loop advisory recommendations.
- **Public Judge Mode (`PUBLIC_DEMO_MODE=true`):** Opens directly into the live SOC Control Plane with zero login friction while maintaining optional RBAC operator sign-in and full audit logging.

---

## Quick Start (Local Development)

### 1. Backend (FastAPI + SQLAlchemy)
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```
The backend auto-initializes the database (`mirage_local.db` locally, or PostgreSQL via `DATABASE_URL`) and seeds decoy assets, canary traps, deception policies, and an initial Signal-in-the-Noise demonstration baseline.

Run backend tests:
```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```

### 2. Frontend (Next.js + Tailwind + React Flow)
```powershell
cd frontend
npm install
npm run dev
```
Open `http://localhost:3000` — no login required.

---

## Docker Compose (PostgreSQL + Backend + Frontend)
```bash
docker compose up --build
```

---

## Public Cloud Deployment (Shareable Judge URL — No Login Required)

### Option A: Render Blueprint (`render.yaml`)
1. Push this repository to GitHub.
2. In Render, choose **New -> Blueprint** and select the repo (`render.yaml` provisions `mirage-db` PostgreSQL, `mirage-backend`, and `mirage-frontend` with `PUBLIC_DEMO_MODE=true`).
3. Set `NEXT_PUBLIC_API_URL` on `mirage-frontend` to the deployed `mirage-backend` URL (`https://<mirage-backend>.onrender.com`), then trigger a frontend redeploy.

### Option B: Render/Railway (Backend) + Vercel (Frontend)
1. Deploy `backend/` using `backend/Dockerfile` with `PUBLIC_DEMO_MODE=true` and `CORS_ORIGINS=https://<your-vercel-app>.vercel.app`.
2. Deploy `frontend/` to Vercel with root directory `frontend` and environment variable `NEXT_PUBLIC_API_URL=https://<your-backend-url>`.
3. Share the Vercel URL with judges — they can immediately explore incidents, trigger simulations, probe `/decoy/*` trap endpoints, inspect the Behavioural Graph, and run investigations without signing in.

---

## Safety & Security Guardrails
- All deceptive assets and canary tokens (`mrg_canary_*`, `AKIAMIRAGECANARY*`) are strictly synthetic.
- Simulated scenarios run only against local decoy surfaces and are explicitly tagged `telemetry_origin="simulated_scenario"` vs live `/decoy/*` sensor hits (`decoy_sensor`) and `opencanary`.
- Adaptive deception mutates only internal decoy configurations within whitelisted non-destructive policies; AI investigator recommendations remain advisory until approved by an analyst.
