# SENTINEL-X Operator User Manual

## 1. Authentication & Roles
Navigate to `/login`.
- **Admin** (`admin` / configured seed password): Full control including firewall rule approvals, rollbacks, system settings, and user auditing.
- **Analyst** (via Register or analyst account): Can run live capture, upload PCAPs/datasets, train ML models, execute agents, label traffic, propose mitigations, and generate PDF reports.
- **Viewer**: Read-only monitoring & report access.

## 2. Dashboard Navigation Guide

1. **Overview (`/`)**: Displays real-time KPIs, traffic volume timeline, benign vs malicious split, attack/protocol/severity charts, recent incidents, and the **Platform Operational Status** card showing which modules are `REAL IMPLEMENTATION`, `SIMULATION`, or `NOT CONFIGURED`.
2. **Live Monitoring (`/live`)**: Choose an authorized interface, optionally set a BPF filter, and click **Start Live Capture**. View live packet metadata streaming over WebSocket and filter by protocol, severity, or IP.
3. **Traffic Analysis (`/traffic`)**: Inspect aggregated 5-tuple flows, packets/sec, bytes/sec, SYN/RST counts, unique destination ports per source IP, and anomaly scores.
4. **PCAP & Datasets (`/pcap`)**:
   - Upload `.pcap` or `.pcapng` captures for background analysis.
   - Upload `.csv` datasets (auto-detects CIC-IDS2017 and UNSW-NB15 headers, with custom column mapping overrides).
   - Load built-in authorized lab samples tagged explicitly as `SIMULATED_LAB_SAMPLE`.
5. **AI Agent Swarm (`/agents`)**: Monitor all 6 LangGraph agents, toggle enablement, execute individual agents or the full swarm, and inspect task durations and inter-agent logs.
6. **Detection Center (`/detections`)**: Triage alerts (`OPEN`, `INVESTIGATING`, `CONFIRMED`, `FALSE_POSITIVE`, `RESOLVED`), review evidence JSON, and click **Propose Block** to send a rule to Defense Center.
7. **Threat Intelligence (`/threat-intel`)**: Manage local verified IP/domain indicators and inspect recurrence counts across historical sessions.
8. **Defense Center (`/defense`)**: Review pending firewall mitigation proposals, approve/reject rules (admin only), unblock individual IPs, or trigger **Emergency Rollback All**.
9. **Labeling Tasks (`/labeling`)**: Review predicted labels and explanations, set verified ground-truth labels individually or in bulk, and export the labeled dataset to CSV.
10. **Evaluation Metrics (`/evaluation`)**: Train Random Forest, Decision Tree, Gradient Boosting, XGBoost, or Isolation Forest models and run Binary or Multiclass ground-truth evaluations displaying TP, FP, TN, FN, Precision, Recall, F1-Score, and Confusion Matrix.
11. **Reports (`/reports`)**: Generate comprehensive ReportLab PDF cybersecurity reports and download historical PDFs.
12. **System Settings (`/settings`)**: Inspect module health, adjust defense/swarm settings, verify Suricata `eve.json` log paths, and view security audit logs.
