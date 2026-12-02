# SENTINEL-X — AI Multi-Agent Network Traffic Intelligence & Defense Platform

**SENTINEL-X** is a full-stack, production-oriented cybersecurity monitoring, anomaly detection, machine learning evaluation, multi-agent orchestration, and controlled defense platform built for network security operations and university cybersecurity research.

---

## Table of Contents
1. [Project Overview](#project-overview)
2. [System Architecture](#system-architecture)
3. [Technologies Used](#technologies-used)
4. [Core Features](#core-features)
5. [Project Directory Structure](#project-directory-structure)
6. [Installation](#installation)
7. [Configuration](#configuration)
8. [How to Run Locally](#how-to-run-locally)
9. [Operational Workflows](#operational-workflows)
10. [Known Limitations & Operational Statuses](#known-limitations--operational-statuses)
11. [Automated Testing](#automated-testing)

---

## Project Overview

SENTINEL-X monitors real network traffic from authorized OS interfaces, parses offline `.pcap`/`.pcapng` packet captures, ingests standard cybersecurity CSV datasets (CIC-IDS2017, UNSW-NB15, or custom mapped schemas), correlates detections using deterministic heuristics + Suricata alerts + Scikit-learn/XGBoost ML models, orchestrates six specialized AI agents via **LangGraph**, provides human-in-the-loop traffic labeling and ground-truth confusion-matrix verification (TP/FP/TN/FN), enforces approval-gated firewall rules, and exports executive cybersecurity reports to PDF.

---

## System Architecture

```
NETWORK TRAFFIC (Live Scapy/Npcap | PCAP/PCAPNG | CSV Datasets)
        │
        ▼
TRAFFIC COLLECTOR AGENT  ──► Packet Metadata & 5-Tuple Flow Extraction
        │
        ▼
LANGGRAPH AGENT ORCHESTRATOR (Event-Driven StateGraph)
  ├──► Detection Agent          (Heuristics + Suricata eve.json + ML Inference)
  ├──► Labeling Agent           (8-Class Labeling + Confidence + Review Queue)
  ├──► Threat Intel Agent       (Local Historical Correlation, Zero Fabricated OSINT)
  ├──► Defense Agent            (Approval-Gated Firewall Proposals + Dry-Run/TTL/Rollback)
  └──► Reporting Agent          (Telemetry Aggregation + Matplotlib + ReportLab PDF)
        │
        ▼
NORMALIZED DATABASE (20 Tables: PostgreSQL / SQLite fallback)
        │
        ├──► REST API (FastAPI + JWT RBAC + Rate Limiting)
        └──► WebSocket (/ws/live) ──► React + TypeScript SOC Dashboard
```

### Handling of Configurable Swarm Scale ("1M Agent")
The lecturer specification mentions "1M Agent" without defining a literal million-process requirement. SENTINEL-X implements an event-driven **LangGraph** multi-agent architecture with **6 specialized agent roles** whose worker concurrency (`worker_concurrency` per agent and `MAX_SWARM_WORKERS`) is configurable via database settings and environment variables rather than spawning unnecessary processes per packet.

---

## Technologies Used

- **Frontend:** React 18, TypeScript, Vite, Tailwind CSS, Recharts, Lucide Icons, Axios
- **Backend:** Python 3.14, FastAPI, Uvicorn, Pydantic v2, SlowAPI (rate limiting), PyJWT, Bcrypt
- **Network Capture & Parsing:** Scapy (with Npcap on Windows / libpcap on Linux), psutil, optional PyShark/TShark adapter
- **Intrusion Detection:** Deterministic signature & statistical engine + Suricata `eve.json` alert parser
- **Machine Learning:** Scikit-learn (Random Forest, Decision Tree, Gradient Boosting, Isolation Forest), XGBoost, Pandas, NumPy, Joblib
- **Multi-Agent Orchestration:** LangGraph (`StateGraph`)
- **Database & Migrations:** SQLAlchemy 2.x, Alembic (20 normalized tables supporting PostgreSQL UUID/JSONB and local SQLite WAL)
- **Background Queue:** Redis + Celery configuration (with automatic in-process `ThreadPoolExecutor` fallback)
- **Reporting:** ReportLab + Matplotlib

---

## Core Features

1. **Real-Time Network Monitoring:** Authorized interface discovery, live Scapy/Npcap capture, BPF filters, search & filtering, and WebSocket live stream.
2. **Offline PCAP & Dataset Analyzer:** Upload `.pcap`/`.pcapng`, or import CIC-IDS2017 / UNSW-NB15 / custom CSV datasets with automatic column detection and separate ground-truth storage.
3. **Hybrid Detection Engine:** Detects Port Scans, DoS, DDoS, Brute-Force, Web Attacks, Botnet/C2 indicators, and ML anomalies with `LOW`/`MEDIUM`/`HIGH`/`CRITICAL` severity and evidence.
4. **Multi-Agent Swarm (LangGraph):** Orchestrated Collector, Detection, Labeling, Threat Intelligence, Defense, and Reporting agents with execution timings and inter-agent logs.
5. **Labeling Workflow:** 8 canonical classes (`BENIGN`, `DOS`, `DDOS`, `PORT_SCAN`, `BRUTE_FORCE`, `BOTNET`, `WEB_ATTACK`, `UNKNOWN`), manual correction, bulk labeling, CSV export, and strict separation of `ground_truth_labels` from predictions.
6. **TP / FP / TN / FN Evaluation:** Exact Accuracy, Precision, Recall, F1-Score, binary & multiclass confusion matrices, and per-class breakdowns requiring verified ground truth.
7. **Controlled Defense Module:** Supports `simulation` (Windows default), `ufw`, `nftables`, and `iptables` using parameterized `shell=False` commands, default `DRY-RUN` mode, admin approval, TTL expiration, and emergency rollback.
8. **PDF Reporting:** Multi-section ReportLab PDF incident reports with embedded charts, attack tables, confusion matrices, defense history, and report history.

---

## Project Directory Structure

| Directory | Purpose |
|---|---|
| `frontend/` | React + TypeScript + Vite SOC dashboard application |
| `backend/` | FastAPI application, SQLAlchemy models, Alembic migrations, ML, agents, and tests |
| `data/` | Raw/processed files, uploaded datasets (`data/datasets/`), lab samples (`data/samples/`), and local SQLite DB |
| `models/` | Persisted versioned `.joblib` ML pipeline artifacts |
| `captures/` | Uploaded `.pcap` / `.pcapng` capture files |
| `reports/` | Generated ReportLab `.pdf` incident reports and Matplotlib chart images (`reports/charts/`) |
| `logs/` | Application runtime log directory |
| `docs/` | Architecture, API reference, User Manual, and University Demo documentation |
| `scripts/` | Utility scripts including `generate_lab_samples.py` |

---

## Installation

### Prerequisites
- **Python 3.11+** (tested on Python 3.14)
- **Node.js 20+** and **npm**
- **Npcap** (on Windows, required for Scapy live packet capture) or `libpcap` (on Linux)
- *(Optional)* Docker & Docker Compose, PostgreSQL 16+, Redis 7+, Suricata IDS, TShark

### 1. Environment Configuration
```powershell
Copy-Item .env.example .env
# Edit .env to set SECRET_KEY, SEED_ADMIN_PASSWORD, and DATABASE_URL if using PostgreSQL
```

### 2. Backend Setup
```powershell
cd backend
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
cd ..
```

### 3. Frontend Setup
```powershell
cd frontend
npm install
npm run build
cd ..
```

### 4. Generate Lab Sample PCAP & Datasets (Optional for Demo/Testing)
```powershell
backend\.venv\Scripts\python.exe scripts\generate_lab_samples.py
```

---

## Configuration

Key settings in `.env` (see `.env.example`):
- `DATABASE_URL`: Defaults to local SQLite (`sqlite:///./data/sentinel_x.db`). For PostgreSQL: `postgresql+psycopg2://sentinel:password@localhost:5432/sentinel_x`.
- `FIREWALL_BACKEND`: `simulation` (default safe Windows mode), `ufw`, `nftables`, or `iptables`.
- `FIREWALL_DRY_RUN`: `true` by default so host kernel rules are never modified unintentionally.
- `FIREWALL_REQUIRE_APPROVAL`: `true` by default; requires an `admin` user to approve mitigation rules.
- `SURICATA_EVE_LOG_PATH`: Path to Suricata `eve.json` if Suricata is installed on the host.
- `CAPTURE_PAYLOAD_ENABLED`: `false` by default for packet privacy (metadata only).

---

## How to Run Locally

### Option A: Windows Quick Start (`.bat`)
Double-click [start_sentinel_x.bat](start_sentinel_x.bat) (or run it from terminal) to verify `.env`, start both the FastAPI backend (`:8000`) and Vite React dashboard (`:5173`), and open `http://localhost:5173` automatically. Use [stop_sentinel_x.bat](stop_sentinel_x.bat) to shut down both servers cleanly.

### Option B: Manual Local Development Servers
**Terminal 1 — Backend (FastAPI + Uvicorn):**
```powershell
cd backend
.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload
```

**Terminal 2 — Frontend (Vite Dev Server):**
```powershell
cd frontend
npm run dev
```
Open `http://localhost:5173` and sign in with the seed admin account configured in `.env` (`admin` / `admin` from `.env.example` — change immediately for production use).
Swagger API Docs are served at `http://127.0.0.1:8000/docs`.

### Option C: Docker Compose (Linux / Docker Desktop Environments)
```bash
docker compose up --build
```

---

## Operational Workflows

### Monitor Live Network Traffic
1. Open **Live Monitoring** (`/live`).
2. Select an authorized active network interface (e.g., `Ethernet`) and optional BPF filter (e.g., `tcp or udp`).
3. Click **Start Live Capture**. Packets stream in real time via WebSocket (`/ws/live`), flows are extracted in background batches, and the LangGraph swarm evaluates detections automatically.

### Upload & Analyze a PCAP File
1. Open **PCAP & Datasets** (`/pcap`).
2. Upload a `.pcap` or `.pcapng` file (or click **Load** on `lab_mixed_traffic.pcap` under *Authorized Lab Samples*).
3. Inspect parsed flows, severity, and correlated detection alerts.

### Configure Suricata IDS
1. Install Suricata and configure `eve.json` output.
2. Set `SURICATA_EVE_LOG_PATH` in `.env` or test the path under **System Settings** (`/settings`).
3. When configured, the Detection Agent correlates Suricata alert events (`SURICATA_EVE`) alongside heuristic rules and ML predictions.

### Train ML Models & Evaluate TP/FP/TN/FN
1. Import a labeled CSV dataset (CIC-IDS2017, UNSW-NB15, or custom mapped CSV) in **PCAP & Datasets**, or label captured flows in **Labeling Tasks**.
2. Go to **Evaluation Metrics** (`/evaluation`), select an algorithm (`Random Forest`, `Decision Tree`, `Gradient Boosting`, `XGBoost`, or `Isolation Forest`), and click **Train & Activate**. Preprocessing fits strictly on the stratified training split to prevent data leakage.
3. Click **Compute TP/FP/TN/FN** in `BINARY` or `MULTICLASS` mode to generate Precision, Recall, F1-Score, Accuracy, and the Confusion Matrix.

### Execute AI Agents
1. Open **AI Agent Swarm** (`/agents`).
2. Inspect each agent's status, worker count, last execution duration, and communication logs.
3. Click **Execute Agent** for a single agent or **Run Full LangGraph Swarm** to execute the complete orchestrated workflow.

### Use the Controlled Defense Module
1. High/Critical detections generate proposals in **Defense Center** (`/defense`), or an analyst submits a manual IP block proposal.
2. An `admin` operator reviews the validated command preview and clicks **Approve** (executes in `DRY-RUN`/`SIMULATION` unless live Linux firewall execution is explicitly enabled), **Reject**, **Unblock**, or **Emergency Rollback All**.

### Generate & Export PDF Reports
1. Open **Reports** (`/reports`), enter a report title and scope (all telemetry or a specific session), and click **Generate PDF Report**.
2. Click **PDF** to download the ReportLab report containing executive summary, charts, suspicious IPs, detection evidence, confusion matrix, and defense audit history.

---

## Known Limitations & Operational Statuses

Every subsystem exposes its real runtime status (`REAL IMPLEMENTATION`, `SIMULATION`, `NOT CONFIGURED`, or `ERROR`) in `/api/health` and the Dashboard:
- **Live Packet Capture:** `REAL IMPLEMENTATION` on hosts with Npcap/libpcap (verified on Windows with Scapy + Npcap).
- **Firewall Defense on Windows:** Runs in `SIMULATION` / `DRY-RUN` mode because Linux `ufw`/`nftables`/`iptables` do not exist natively on Windows.
- **Suricata IDS & PyShark/TShark:** Marked `NOT CONFIGURED` when `suricata` or `tshark` binaries / `eve.json` logs are absent; Scapy handles packet & PCAP parsing natively.
- **Database & Task Queue Fallback:** Uses local SQLite (WAL mode) and in-process `ThreadPoolExecutor` when PostgreSQL/Redis are not running locally; switching `DATABASE_URL` and `REDIS_URL` enables PostgreSQL + Celery immediately without code changes.
- **Optional External LLM:** Marked `NOT CONFIGURED` unless an API key is supplied; all detection, labeling, defense, and reporting workflows operate deterministically without paid LLM APIs.

---

## Automated Testing

Run backend tests (`pytest`) and frontend tests (`vitest` + TypeScript build):
```powershell
cd backend
.venv\Scripts\python.exe -m pytest -v
cd ..\frontend
npm test
npm run build
```
