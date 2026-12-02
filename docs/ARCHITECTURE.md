# SENTINEL-X System Architecture

## 1. Layered Modular Design

- **Presentation Layer (`frontend/`)**: React 18 + TypeScript single-page SOC interface using Tailwind CSS and Recharts for real-time visualization, connected to FastAPI via REST (`/api/*`) and authenticated WebSocket (`/ws/live`).
- **API & Security Layer (`backend/app/api/`, `backend/app/core/`)**: FastAPI routers protected by PyJWT bearer authentication, bcrypt password hashing, role-based access control (`admin`, `analyst`, `viewer`), SlowAPI rate limiting, file upload validation, and audit logging.
- **Ingestion & Telemetry Layer (`backend/app/monitoring/`)**:
  - `interfaces.py`: OS interface discovery via `psutil` + Scapy `get_working_ifaces()`.
  - `capture_service.py`: Background `AsyncSniffer` with thread-safe buffering and 1.2-second batch flushing.
  - `packet_parser.py`: Metadata-only packet extraction (privacy-preserving; raw payloads omitted by default).
  - `flow_extractor.py`: Bidirectional/unidirectional 5-tuple flow aggregation computing PPS, BPS, packet size statistics, TCP flag distributions, and per-source destination port fan-out.
  - `pcap_dataset.py`: Streaming `PcapReader` parser + configurable CSV importer supporting CIC-IDS2017, UNSW-NB15, and custom column mapping.
- **Detection & ML Layer (`backend/app/detection/`, `backend/app/ml/`)**:
  - `rules_engine.py`: Deterministic signature and statistical detectors (Port Scan, DoS, DDoS, Brute-Force, Web Attack, Botnet/C2).
  - `suricata.py`: Real `eve.json` alert parser & flow correlator.
  - `pipeline.py`: Leakage-free Scikit-learn/XGBoost `Pipeline` (`ColumnTransformer` fit strictly on training split) with joblib artifact versioning.
  - `evaluator.py`: Exact TP, FP, TN, FN, Accuracy, Precision, Recall, F1-Score, and binary/multiclass confusion matrix computation.
- **Multi-Agent Swarm Layer (`backend/app/agents/`)**:
  - Built with **LangGraph** (`StateGraph`) in `orchestrator.py`.
  - Conditional event-driven routing skips Threat Intelligence & Defense proposal nodes when a batch contains zero malicious/anomalous events.
  - Configurable worker pool concurrency (`MAX_SWARM_WORKERS` / `worker_concurrency` per agent) addresses scalable multi-agent execution cleanly without literal million-process overhead ("1M Agent" requirement interpretation).
- **Controlled Defense Layer (`backend/app/firewall/`)**:
  - Parameterized `subprocess.run(..., shell=False)` builders for `ufw`, `nftables`, `iptables`, plus `simulation` mode.
  - Strict `ipaddress.ip_address()` validation prevents command injection.
  - Enforces default `DRY-RUN`, admin-only approval, automatic TTL expiration, and emergency rollback.
- **Reporting Layer (`backend/app/reporting/`)**:
  - Combines Matplotlib charts with ReportLab multi-section PDF layout (`GeneratedReport` history + streaming binary download).

## 2. Database Schema (20 Normalized Tables)

1. `roles` — RBAC role definitions (`admin`, `analyst`, `viewer`)
2. `users` — Operator credentials, active state, role foreign key
3. `network_interfaces` — Discovered OS adapters & authorization flags
4. `capture_sessions` — Live capture, PCAP, dataset, and sample sessions with explicit `data_source`
5. `packets` — Packet metadata (no payload by default) indexed by `(session_id, timestamp)` and `(src_ip, dst_ip)`
6. `network_flows` — Aggregated 5-tuple flow telemetry, predicted labels, confidence, and JSON features
7. `detection_events` — Security alerts with severity, evidence JSON, source, and review status
8. `agent_registry` — Registered swarm agents, operational status, concurrency, and timing stats
9. `agent_tasks` — Individual tracked task executions per agent
10. `agent_execution_logs` — Structured inter-agent communication and execution logs
11. `threat_intelligence` — Local threat intel records distinguishing `VERIFIED_LOCAL_INTEL`, `HISTORICAL_CORRELATION`, and `HEURISTIC_FINDING`
12. `labeling_tasks` — Human-in-the-loop review queue storing predicted label & confidence
13. `ground_truth_labels` — Verified true labels stored independently from predictions
14. `firewall_rules` — Proposed, approved, applied, dry-run, expired, and rolled-back mitigation rules
15. `defense_actions` — Immutable audit log of executed/simulated firewall commands
16. `evaluation_results` — Verified TP/FP/TN/FN, metrics, and confusion matrices
17. `ml_models` — Versioned trained model metadata and artifact paths
18. `generated_reports` — Report metadata and PDF file references
19. `audit_logs` — Security audit log of logins, config updates, approvals, and training runs
20. `system_settings` — Runtime defense, monitoring, detection, and swarm configuration
