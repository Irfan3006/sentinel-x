# SENTINEL-X University Presentation & Live Demo Script

## Preparation Before Presentation
1. Ensure backend (`uvicorn app.main:app --port 8000`) and frontend (`npm run dev` on port `5173`) are running.
2. Open `http://localhost:5173` and log in as `admin`.
3. Open `http://127.0.0.1:8000/docs` in a second tab to showcase live OpenAPI/Swagger documentation.

## 5-Minute Live Demonstration Flow

### Step 1: Architecture & Operational Transparency (`Overview`)
- Point out the KPI cards, Recharts visualizations, and the **Platform Operational Status** panel.
- Highlight how `packet_capture`, `ml_engine`, and `agent_swarm` run as `REAL IMPLEMENTATION`, while Windows firewall defense runs transparently in `SIMULATION` / `DRY-RUN` mode without inventing capabilities.

### Step 2: Real Live Traffic Capture (`Live Monitoring`)
- Select the active host interface (e.g. `Ethernet`), click **Start Live Capture**, browse a website or run `ping 8.8.8.8` in a terminal to generate real packets, watch packets stream in via WebSocket, and click **Stop Capture**.

### Step 3: Offline PCAP Attack Analysis (`PCAP & Datasets`)
- Load `lab_mixed_traffic.pcap` (generated via Scapy containing normal DNS/HTTPS, a 15-port SYN scan, a TCP SYN flood, and SSH brute-force attempts).
- Show how the platform extracts 5-tuple flows and detects `PORT_SCAN`, `DOS`, and `BRUTE_FORCE` automatically.

### Step 4: Multi-Agent Swarm Execution (`AI Agent Swarm`)
- Show the 6 specialized LangGraph agents (`Traffic Collector`, `Detection`, `Labeling`, `Threat Intelligence`, `Defense`, `Reporting`), click **Run Full LangGraph Swarm**, and inspect the live inter-agent communication log and millisecond execution timings.

### Step 5: ML Training & TP/FP/TN/FN Evaluation (`PCAP & Datasets` -> `Evaluation Metrics`)
- Load `lab_cic_ids2017_sample.csv` (120 labeled flows, stored with ground truth separate from predictions).
- In **Evaluation Metrics**, train a **Random Forest** or **XGBoost** model (showing stratified train/test split to avoid data leakage).
- Run **Multiclass Evaluation** and show TP, FP, TN, FN, Accuracy, Precision, Recall, F1-Score, and the interactive Confusion Matrix.

### Step 6: Human-in-the-Loop Labeling & Controlled Defense (`Labeling Tasks` -> `Defense Center`)
- Show how predicted labels and ground-truth labels are stored separately in **Labeling Tasks**.
- In **Defense Center**, approve a Defense Agent proposal to block `10.99.0.50` (demonstrating validated non-shell command preview in safe `DRY-RUN` mode), then demonstrate **Unblock** / **Emergency Rollback All**.

### Step 7: Incident PDF Report (`Reports`)
- Generate a new report in **Reports** and download the generated PDF to display executive summary, Matplotlib charts, confusion matrix, and defense audit trail.
