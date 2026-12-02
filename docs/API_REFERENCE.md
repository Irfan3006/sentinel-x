# SENTINEL-X REST & WebSocket API Reference

Interactive OpenAPI / Swagger UI is served live at `GET /docs` and ReDoc at `GET /redoc`.

## 1. Authentication (`/api/auth`)
- `POST /api/auth/login` — Authenticate with username/email and password; returns JWT Bearer token and user profile.
- `POST /api/auth/register` — Register a new analyst account (hashes password with bcrypt).
- `GET /api/auth/me` — Return the authenticated operator's profile and RBAC role.
- `GET /api/auth/users` *(admin)* — List registered users.

## 2. Network Monitoring (`/api/monitoring`)
- `GET /api/monitoring/interfaces` — Discover and list authorized host network interfaces via Scapy & psutil.
- `POST /api/monitoring/start` *(admin, analyst)* — Start real-time Scapy/Npcap live capture on an authorized interface (`interface_name`, optional `bpf_filter`).
- `POST /api/monitoring/stop` *(admin, analyst)* — Stop the active live capture session cleanly.
- `GET /api/monitoring/status` — Retrieve live capture running state and buffer counters.
- `GET /api/monitoring/traffic` — Query packet metadata logs with search, protocol, severity, label, and suspicious filters.
- `GET /api/monitoring/flows` — Query aggregated 5-tuple network flows and anomaly telemetry.
- `GET /api/monitoring/overview` — Retrieve KPI totals, chart datasets, recent incidents, and subsystem operational status.

## 3. PCAP & CSV Dataset Analysis (`/api/pcap`, `/api/datasets`)
- `POST /api/pcap/upload` *(admin, analyst)* — Upload `.pcap` / `.pcapng` / `.cap` files (validated size & extension).
- `POST /api/pcap/analyze` *(admin, analyst)* — Queue background PCAP parsing, flow extraction, and LangGraph swarm evaluation.
- `GET /api/pcap/sessions` — List live, PCAP, dataset, and lab sample sessions.
- `GET /api/pcap/{id}/status` — Poll processing progress percentage and session status.
- `GET /api/pcap/{id}/results` — Retrieve parsed flows and detections for a session.
- `GET /api/datasets/presets` — Return built-in column mapping presets (`sentinel_standard`, `cic_ids2017`, `unsw_nb15`).
- `POST /api/datasets/upload` *(admin, analyst)* — Upload CSV dataset and inspect detected columns & preview rows.
- `POST /api/datasets/analyze` *(admin, analyst)* — Ingest CSV flows with selected preset or custom column mapping, storing ground truth separately.
- `GET /api/datasets/samples` — List sample files in `data/samples/`.
- `POST /api/datasets/samples/load` *(admin, analyst)* — Load a lab sample tagged explicitly as `SIMULATED_LAB_SAMPLE`.

## 4. Detection Center (`/api/detections`) & Threat Intelligence (`/api/threat-intel`)
- `GET /api/detections` — Filter and list detection events (`severity`, `attack_category`, `investigation_status`, `search`).
- `GET /api/detections/{id}` — Retrieve full detection evidence JSON.
- `POST /api/detections/{id}/review` *(admin, analyst)* — Update investigation status (`OPEN`, `INVESTIGATING`, `CONFIRMED`, `FALSE_POSITIVE`, `RESOLVED`).
- `GET /api/threat-intel` — List local threat intelligence indicators (`VERIFIED_LOCAL_INTEL`, `HISTORICAL_CORRELATION`, `HEURISTIC_FINDING`).
- `POST /api/threat-intel` *(admin, analyst)* — Add verified local IP/domain threat indicator.
- `DELETE /api/threat-intel/{id}` *(admin)* — Delete local threat intelligence entry.

## 5. Multi-Agent Swarm (`/api/agents`)
- `GET /api/agents` — List registered specialized agents, statuses, worker concurrency, and metrics.
- `GET /api/agents/{id}` — Inspect single agent details.
- `PATCH /api/agents/{id}` *(admin)* — Enable/disable agent or configure `worker_concurrency`.
- `POST /api/agents/{id}/execute` *(admin, analyst)* — Execute a single specialized agent task.
- `POST /api/agents/swarm/run` *(admin, analyst)* — Trigger the full LangGraph StateGraph orchestrator pipeline.
- `GET /api/agents/tasks` — List agent task execution history.
- `GET /api/agents/logs` — List inter-agent communication and execution logs.

## 6. Controlled Defense (`/api/defense`)
- `GET /api/defense/rules` — List proposed, approved, dry-run, applied, expired, and rolled-back firewall rules.
- `GET /api/defense/actions` — View immutable firewall execution audit history.
- `POST /api/defense/proposals` *(admin, analyst)* — Submit validated IP/port mitigation proposal (`PENDING_APPROVAL`).
- `POST /api/defense/approve` *(admin)* — Approve and execute rule via parameterized driver (defaults to `DRY-RUN`/`SIMULATION`).
- `POST /api/defense/reject` *(admin)* — Reject mitigation proposal.
- `POST /api/defense/unblock` *(admin)* — Unblock/rollback an active or dry-run firewall rule.
- `POST /api/defense/rollback` *(admin)* — Emergency rollback all active/dry-run rules.

## 7. Labeling, Machine Learning & Evaluation (`/api/labeling`, `/api/ml`, `/api/evaluation`)
- `GET /api/labeling/tasks` — List labeling tasks (`predicted_label`, confidence, explanation, separate `ground_truth_label`).
- `POST /api/labeling/tasks` *(admin, analyst)* — Create manual labeling task or run Labeling Agent.
- `PATCH /api/labeling/tasks/{id}` *(admin, analyst)* — Assign/correct ground-truth label and review status.
- `POST /api/labeling/bulk` *(admin, analyst)* — Bulk update ground-truth labels and status.
- `GET /api/labeling/export` — Export verified ground-truth labeled flows as CSV.
- `GET /api/ml/models` — List trained and versioned ML models.
- `POST /api/ml/train` *(admin, analyst)* — Train Random Forest, Decision Tree, Gradient Boosting, XGBoost, or Isolation Forest using stratified split before preprocessing.
- `POST /api/ml/models/{id}/activate` *(admin, analyst)* — Set active ML inference model.
- `POST /api/evaluation/run` *(admin, analyst)* — Compute TP, FP, TN, FN, Accuracy, Precision, Recall, F1-Score, and Confusion Matrix against ground-truth labels.
- `GET /api/evaluation/results` — List historical evaluation runs.
- `GET /api/evaluation/confusion-matrix` — Fetch latest or specific confusion matrix breakdown.

## 8. Reports & System Health (`/api/reports`, `/api/health`, `/api/settings`)
- `POST /api/reports/generate` *(admin, analyst)* — Generate a multi-section ReportLab PDF report with charts.
- `GET /api/reports` — List generated reports.
- `GET /api/reports/{id}` — Inspect report summary JSON.
- `GET /api/reports/{id}/download` — Stream PDF binary download.
- `GET /api/health` — Public system & subsystem status check.
- `GET /api/settings` — Read platform configuration settings.
- `PATCH /api/settings` *(admin)* — Update platform settings.
- `GET /api/audit-logs` *(admin, analyst)* — View security audit logs.
- `POST /api/suricata/check` *(admin, analyst)* — Validate and read a Suricata `eve.json` alert log.

## 9. Real-Time WebSocket (`/ws/live`)
- Connect to `ws://<host>:8000/ws/live?token=<JWT>`
- Emits JSON frames: `{ "type": "live_traffic" | "detection_alert" | "agent_update" | "defense_update" | "session_progress", "data": ... }`
