from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
import uuid

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from reportlab.lib import colors  # noqa: E402
from reportlab.lib.pagesizes import A4  # noqa: E402
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet  # noqa: E402
from reportlab.lib.units import inch  # noqa: E402
from reportlab.platypus import (  # noqa: E402
    Image,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.entities import (
    AgentRegistry,
    CaptureSession,
    DefenseAction,
    DetectionEvent,
    EvaluationResult,
    FirewallRule,
    GeneratedReport,
    NetworkFlow,
)


def _generate_charts(
    report_code: str,
    attack_dist: dict[str, int],
    severity_dist: dict[str, int],
    charts_dir: Path,
) -> tuple[Optional[Path], Optional[Path]]:
    attack_chart_path: Optional[Path] = None
    severity_chart_path: Optional[Path] = None

    if attack_dist:
        fig, ax = plt.subplots(figsize=(5.5, 2.8), dpi=140)
        labels = list(attack_dist.keys())
        values = list(attack_dist.values())
        palette = ["#38bdf8", "#f97316", "#ef4444", "#eab308", "#a855f7", "#ec4899", "#14b8a6", "#64748b"]
        bars = ax.barh(labels, values, color=palette[: len(labels)])
        ax.set_title("Traffic & Attack Category Distribution", fontsize=10, fontweight="bold", color="#0f172a")
        ax.set_xlabel("Flow / Event Count", fontsize=8)
        ax.tick_params(axis="both", labelsize=8)
        ax.grid(axis="x", linestyle="--", alpha=0.4)
        for bar, val in zip(bars, values):
            ax.text(val + max(values) * 0.01, bar.get_y() + bar.get_height() / 2, str(val), va="center", fontsize=8)
        plt.tight_layout()
        attack_chart_path = charts_dir / f"{report_code}_attacks.png"
        plt.savefig(attack_chart_path)
        plt.close(fig)

    if severity_dist:
        fig, ax = plt.subplots(figsize=(5.5, 2.8), dpi=140)
        order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        sev_labels = [s for s in order if severity_dist.get(s, 0) > 0] or list(severity_dist.keys())
        sev_values = [severity_dist.get(s, 0) for s in sev_labels]
        sev_colors = {"LOW": "#22c55e", "MEDIUM": "#eab308", "HIGH": "#f97316", "CRITICAL": "#ef4444"}
        bar_cols = [sev_colors.get(s, "#64748b") for s in sev_labels]
        ax.bar(sev_labels, sev_values, color=bar_cols)
        ax.set_title("Detection Severity Distribution", fontsize=10, fontweight="bold", color="#0f172a")
        ax.set_ylabel("Detections", fontsize=8)
        ax.tick_params(axis="both", labelsize=8)
        ax.grid(axis="y", linestyle="--", alpha=0.4)
        plt.tight_layout()
        severity_chart_path = charts_dir / f"{report_code}_severity.png"
        plt.savefig(severity_chart_path)
        plt.close(fig)

    return attack_chart_path, severity_chart_path


def _styled_table(data: list[list[Any]], col_widths=None) -> Table:
    tbl = Table(data, colWidths=col_widths, repeatRows=1)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 8),
                ("FONTSIZE", (0, 1), (-1, -1), 8),
                ("ALIGN", (0, 0), (-1, -1), "LEFT"),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    return tbl


def generate_incident_report(
    db: Session,
    title: str = "SENTINEL-X Cybersecurity Incident Report",
    session_id: Optional[str] = None,
    created_by: Optional[str] = None,
) -> GeneratedReport:
    settings = get_settings()
    report_code = f"SX-RPT-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:4].upper()}"
    pdf_path = settings.reports_path / f"{report_code}.pdf"
    charts_dir = settings.reports_path / "charts"

    session_obj: Optional[CaptureSession] = None
    if session_id:
        session_obj = db.query(CaptureSession).filter(CaptureSession.id == session_id).first()

    flow_q = db.query(NetworkFlow)
    det_q = db.query(DetectionEvent)
    if session_obj:
        flow_q = flow_q.filter(NetworkFlow.session_id == session_obj.id)
        det_q = det_q.filter(DetectionEvent.session_id == session_obj.id)

    flows = flow_q.order_by(NetworkFlow.created_at.desc()).limit(2000).all()
    detections = det_q.order_by(DetectionEvent.detected_at.desc()).limit(500).all()
    agents = db.query(AgentRegistry).order_by(AgentRegistry.name.asc()).all()
    fw_rules = db.query(FirewallRule).order_by(FirewallRule.created_at.desc()).limit(30).all()
    actions = db.query(DefenseAction).order_by(DefenseAction.executed_at.desc()).limit(30).all()

    eval_q = db.query(EvaluationResult)
    if session_obj:
        eval_q = eval_q.filter((EvaluationResult.session_id == session_obj.id) | (EvaluationResult.session_id.is_(None)))
    latest_eval = eval_q.order_by(EvaluationResult.created_at.desc()).first()

    total_packets = session_obj.total_packets if session_obj else sum(f.packet_count for f in flows)
    total_flows = len(flows)
    benign_count = sum(1 for f in flows if f.predicted_label == "BENIGN")
    malicious_count = sum(1 for f in flows if f.predicted_label != "BENIGN")
    anomaly_count = sum(1 for f in flows if f.is_anomaly)

    attack_dist = dict(Counter(f.predicted_label for f in flows))
    severity_dist = dict(Counter(d.severity for d in detections))
    suspicious_ips = Counter(d.src_ip for d in detections).most_common(12)
    top_ports = Counter(
        f"{f.dst_port}/{f.protocol}" for f in flows if f.dst_port and f.predicted_label != "BENIGN"
    ).most_common(12)

    traffic_source = session_obj.data_source if session_obj else "AGGREGATED_PLATFORM_TELEMETRY"
    source_identifier = (
        session_obj.source_filename or session_obj.interface_name or session_obj.name
        if session_obj
        else "All Active & Historical Sessions"
    )

    attack_chart, severity_chart = _generate_charts(report_code, attack_dist, severity_dist, charts_dir)

    # Build PDF using ReportLab
    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("SXH1", parent=styles["Heading1"], fontSize=16, textColor=colors.HexColor("#0f172a"), spaceAfter=6)
    h2 = ParagraphStyle("SXH2", parent=styles["Heading2"], fontSize=12, textColor=colors.HexColor("#0369a1"), spaceBefore=10, spaceAfter=4)
    body = ParagraphStyle("SXBody", parent=styles["Normal"], fontSize=9, leading=13, textColor=colors.HexColor("#1e293b"))
    small_meta = ParagraphStyle("SXMeta", parent=styles["Normal"], fontSize=8, textColor=colors.HexColor("#475569"))

    doc = SimpleDocTemplate(
        str(pdf_path),
        pagesize=A4,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
    )
    elements: list[Any] = []

    elements.append(Paragraph("SENTINEL-X — AI MULTI-AGENT NETWORK SECURITY REPORT", h1))
    elements.append(Paragraph(f"<b>{title}</b>", body))
    elements.append(
        Paragraph(
            f"Report ID: <b>{report_code}</b> | Generated (UTC): {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')} | Source: <b>{traffic_source}</b> ({source_identifier})",
            small_meta,
        )
    )
    elements.append(Spacer(1, 10))

    # 1. Executive Summary
    elements.append(Paragraph("1. Executive Summary", h2))
    exec_text = (
        f"SENTINEL-X analyzed <b>{total_packets}</b> packets aggregated into <b>{total_flows}</b> network flows "
        f"from <b>{source_identifier}</b> ({traffic_source}). Of the analyzed flows, <b>{benign_count}</b> were classified as BENIGN, "
        f"<b>{malicious_count}</b> were flagged as malicious, and <b>{anomaly_count}</b> triggered anomaly thresholds, "
        f"producing <b>{len(detections)}</b> detection event(s)."
    )
    elements.append(Paragraph(exec_text, body))
    elements.append(Spacer(1, 8))

    kpi_table = _styled_table(
        [
            ["Metric", "Value", "Metric", "Value"],
            ["Total Packets Analyzed", str(total_packets), "Benign Traffic Flows", str(benign_count)],
            ["Total Network Flows", str(total_flows), "Malicious Traffic Flows", str(malicious_count)],
            ["Total Anomalies", str(anomaly_count), "Detection Events", str(len(detections))],
            ["Firewall Rules Logged", str(len(fw_rules)), "Defense Actions Executed", str(len(actions))],
        ],
        col_widths=[1.7 * inch, 1.4 * inch, 1.7 * inch, 1.4 * inch],
    )
    elements.append(kpi_table)

    # 2. Technical Analysis & Visual Charts
    elements.append(Paragraph("2. Technical Traffic & Attack Distribution", h2))
    if attack_chart and attack_chart.is_file():
        elements.append(Image(str(attack_chart), width=5.6 * inch, height=2.8 * inch))
        elements.append(Spacer(1, 6))
    if severity_chart and severity_chart.is_file():
        elements.append(Image(str(severity_chart), width=5.6 * inch, height=2.8 * inch))
        elements.append(Spacer(1, 6))

    dist_rows = [["Attack / Traffic Category", "Flow Count", "Share (%)"]]
    for cat, cnt in sorted(attack_dist.items(), key=lambda kv: kv[1], reverse=True):
        pct = f"{(cnt / max(total_flows, 1)) * 100:.1f}%"
        dist_rows.append([cat, str(cnt), pct])
    elements.append(_styled_table(dist_rows, col_widths=[2.6 * inch, 1.8 * inch, 1.8 * inch]))

    # 3. Suspicious IPs, Ports & Detection Evidence
    elements.append(Paragraph("3. Suspicious IPs, Targeted Ports & Detection Evidence", h2))
    if suspicious_ips:
        ip_rows = [["Suspicious Source IP", "Detection Hits", "Top Targeted Ports (Malicious Flows)"]]
        for idx, (ip_addr, cnt) in enumerate(suspicious_ips[:8]):
            port_str = f"{top_ports[idx][0]} ({top_ports[idx][1]})" if idx < len(top_ports) else "-"
            ip_rows.append([ip_addr, str(cnt), port_str])
        elements.append(_styled_table(ip_rows, col_widths=[2.2 * inch, 1.4 * inch, 2.6 * inch]))
        elements.append(Spacer(1, 8))
    else:
        elements.append(Paragraph("No suspicious source IP addresses were detected in the selected scope.", body))

    if detections:
        det_rows = [["Timestamp (UTC)", "Category", "Severity", "Conf.", "Src -> Dst", "Evidence Summary"]]
        for d in detections[:15]:
            ts_str = d.detected_at.strftime("%H:%M:%S") if d.detected_at else "-"
            flow_str = f"{d.src_ip}:{d.src_port or '*'} -> {d.dst_ip}:{d.dst_port or '*'}"
            det_rows.append([ts_str, d.attack_category, d.severity, f"{d.confidence:.2f}", flow_str, d.summary[:95]])
        elements.append(_styled_table(det_rows, col_widths=[0.8 * inch, 0.9 * inch, 0.7 * inch, 0.5 * inch, 1.5 * inch, 1.8 * inch]))
    else:
        elements.append(Paragraph("No detection events recorded for incident timeline.", body))

    # 4. Multi-Agent Swarm Execution Results
    elements.append(Paragraph("4. Multi-Agent Swarm Analysis Summary", h2))
    agent_rows = [["Agent Name", "Status", "Executions", "Last Duration (ms)", "Role"]]
    for a in agents:
        dur = f"{a.last_duration_ms:.1f}" if a.last_duration_ms is not None else "-"
        agent_rows.append([a.name, a.status, str(a.total_executions), dur, a.role[:65]])
    elements.append(_styled_table(agent_rows, col_widths=[1.5 * inch, 0.9 * inch, 0.8 * inch, 1.0 * inch, 2.0 * inch]))

    # 5. Model Performance & Confusion Matrix
    elements.append(Paragraph("5. Detection Model Evaluation & Confusion Matrix", h2))
    if latest_eval:
        eval_table = _styled_table(
            [
                ["Mode", "Samples", "TP", "FP", "TN", "FN", "Accuracy", "Precision", "Recall", "F1-Score"],
                [
                    latest_eval.evaluation_mode,
                    str(latest_eval.sample_count),
                    str(latest_eval.tp),
                    str(latest_eval.fp),
                    str(latest_eval.tn),
                    str(latest_eval.fn),
                    f"{latest_eval.accuracy:.4f}",
                    f"{latest_eval.precision:.4f}",
                    f"{latest_eval.recall:.4f}",
                    f"{latest_eval.f1_score:.4f}",
                ],
            ],
            col_widths=[0.8 * inch, 0.6 * inch, 0.45 * inch, 0.45 * inch, 0.45 * inch, 0.45 * inch, 0.75 * inch, 0.75 * inch, 0.75 * inch, 0.75 * inch],
        )
        elements.append(eval_table)
        if latest_eval.confusion_matrix and latest_eval.labels_order:
            elements.append(Spacer(1, 6))
            header = ["True \\ Pred"] + [str(l) for l in latest_eval.labels_order]
            cm_rows = [header]
            for lbl, row_vals in zip(latest_eval.labels_order, latest_eval.confusion_matrix):
                cm_rows.append([str(lbl)] + [str(v) for v in row_vals])
            col_w = 6.2 * inch / max(len(header), 1)
            elements.append(_styled_table(cm_rows, col_widths=[col_w] * len(header)))
    else:
        elements.append(
            Paragraph(
                "No verified ground-truth evaluation run exists yet. Run Evaluation Metrics with verified ground-truth labels to populate TP/FP/TN/FN and the confusion matrix.",
                body,
            )
        )

    # 6. Defense Recommendations & Applied Mitigation Actions
    elements.append(Paragraph("6. Defense Recommendations & Mitigation History", h2))
    if fw_rules:
        fw_rows = [["Target IP", "Action", "Driver", "Dry-Run", "Status", "Verification"]]
        for r in fw_rules[:10]:
            fw_rows.append([r.target_ip, r.action_type, r.backend_driver, str(r.is_dry_run), r.status, r.verification_status[:25]])
        elements.append(_styled_table(fw_rows, col_widths=[1.2 * inch, 0.9 * inch, 0.8 * inch, 0.6 * inch, 1.2 * inch, 1.5 * inch]))
    else:
        elements.append(Paragraph("No firewall mitigation rules have been proposed or applied yet.", body))

    elements.append(Spacer(1, 8))
    recommendations = [
        "1. Review HIGH and CRITICAL detections in the Detection Center and confirm source IP legitimacy before approving blocks.",
        "2. Validate predicted labels via the Labeling Tasks human-in-the-loop workflow to grow verified ground-truth datasets.",
        "3. Re-evaluate active ML models after adding ground-truth labels to track TP, FP, TN, and FN drift.",
        "4. Maintain DRY-RUN mode in non-production environments and enforce TTL expiration on temporary IP blocks.",
    ]
    for rec in recommendations:
        elements.append(Paragraph(rec, body))

    # 7. Conclusion
    elements.append(Paragraph("7. Conclusion", h2))
    elements.append(
        Paragraph(
            "This report reflects actual telemetry, deterministic rule & ML evaluations, and audited agent outputs recorded in SENTINEL-X. "
            "All operational statuses (LIVE_CAPTURE, PCAP_FILE, DATASET_CSV, DRY-RUN/SIMULATION) are preserved with full audit traceability.",
            body,
        )
    )

    doc.build(elements)

    summary_json = {
        "attack_distribution": attack_dist,
        "severity_distribution": severity_dist,
        "suspicious_ips": [{"ip": ip, "count": cnt} for ip, cnt in suspicious_ips],
        "top_ports": [{"port": port, "count": cnt} for port, cnt in top_ports],
        "recommendations": recommendations,
        "evaluation_id": latest_eval.id if latest_eval else None,
        "firewall_rules_count": len(fw_rules),
        "defense_actions_count": len(actions),
    }

    report_rec = GeneratedReport(
        report_code=report_code,
        title=title,
        session_id=session_obj.id if session_obj else None,
        traffic_source=traffic_source,
        source_identifier=source_identifier,
        total_packets=total_packets,
        total_flows=total_flows,
        benign_count=benign_count,
        malicious_count=malicious_count,
        anomaly_count=anomaly_count,
        pdf_path=str(pdf_path),
        summary_json=summary_json,
        created_by=created_by,
    )
    db.add(report_rec)
    db.commit()
    db.refresh(report_rec)
    return report_rec
