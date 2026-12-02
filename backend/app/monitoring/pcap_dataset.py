from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
import pandas as pd
from scapy.all import PcapReader

from app.agents.orchestrator import run_swarm_pipeline
from app.core.constants import DataSourceType, TrafficLabel
from app.database.session import SessionLocal
from app.ml.evaluator import normalize_label
from app.models.entities import CaptureSession, GroundTruthLabel, NetworkFlow, Packet
from app.monitoring.flow_extractor import extract_flows_from_packets
from app.monitoring.packet_parser import parse_scapy_packet
from app.websocket.manager import ws_manager


DATASET_PRESETS: dict[str, dict[str, str]] = {
    "sentinel_standard": {
        "src_ip": "src_ip",
        "dst_ip": "dst_ip",
        "src_port": "src_port",
        "dst_port": "dst_port",
        "protocol": "protocol",
        "duration_sec": "duration_sec",
        "packet_count": "packet_count",
        "byte_count": "byte_count",
        "packets_per_sec": "packets_per_sec",
        "bytes_per_sec": "bytes_per_sec",
        "syn_count": "syn_count",
        "ack_count": "ack_count",
        "fin_count": "fin_count",
        "rst_count": "rst_count",
        "unique_dst_ports_by_src": "unique_dst_ports_by_src",
        "label": "label",
    },
    "cic_ids2017": {
        "src_ip": "Source IP",
        "dst_ip": "Destination IP",
        "src_port": "Source Port",
        "dst_port": "Destination Port",
        "protocol": "Protocol",
        "duration_sec": "Flow Duration",
        "packet_count": "Total Fwd Packets",
        "byte_count": "Total Length of Fwd Packets",
        "packets_per_sec": "Flow Packets/s",
        "bytes_per_sec": "Flow Bytes/s",
        "syn_count": "SYN Flag Count",
        "ack_count": "ACK Flag Count",
        "fin_count": "FIN Flag Count",
        "rst_count": "RST Flag Count",
        "label": "Label",
    },
    "unsw_nb15": {
        "src_ip": "srcip",
        "dst_ip": "dstip",
        "src_port": "sport",
        "dst_port": "dsport",
        "protocol": "proto",
        "duration_sec": "dur",
        "packet_count": "spkts",
        "byte_count": "sbytes",
        "packets_per_sec": "rate",
        "label": "attack_cat",
        "binary_label": "label",
    },
}


def _protocol_num_to_name(val: Any) -> str:
    s = str(val or "").strip().upper()
    mapping = {"6": "TCP", "17": "UDP", "1": "ICMP", "53": "DNS", "80": "HTTP", "443": "HTTPS"}
    return mapping.get(s, s if s else "OTHER")


def analyze_pcap_file_task(session_id: str, file_path: str, data_source: str = DataSourceType.PCAP_FILE.value) -> None:
    db = SessionLocal()
    try:
        sess = db.query(CaptureSession).filter(CaptureSession.id == session_id).first()
        if not sess:
            return
        sess.status = "PROCESSING"
        sess.progress_pct = 5.0
        db.commit()

        parsed_packets: list[dict[str, Any]] = []
        idx = 0
        with PcapReader(file_path) as reader:
            for pkt in reader:
                idx += 1
                parsed = parse_scapy_packet(pkt, packet_number=idx)
                if parsed:
                    parsed_packets.append(parsed)
                if idx % 200 == 0:
                    sess.progress_pct = min(45.0, 5.0 + (idx / 2000.0) * 40.0)
                    db.commit()

        sess.progress_pct = 50.0
        sess.total_packets = len(parsed_packets)
        db.commit()

        flows_data = extract_flows_from_packets(parsed_packets)
        flow_models: list[NetworkFlow] = []
        for fdata in flows_data:
            fm = NetworkFlow(session_id=session_id, data_source=data_source, **fdata)
            db.add(fm)
            flow_models.append(fm)
        db.flush()

        flow_by_key = {
            (f.src_ip, f.dst_ip, f.src_port, f.dst_port, f.protocol): f for f in flow_models
        }

        pkt_models: list[Packet] = []
        for pdata in parsed_packets:
            pm = Packet(session_id=session_id, data_source=data_source, **pdata)
            db.add(pm)
            pkt_models.append(pm)
        db.commit()

        sess.progress_pct = 75.0
        db.commit()

        flow_ids = [f.id for f in flow_models]
        if flow_ids:
            run_swarm_pipeline(db, session_id=session_id, flow_ids=flow_ids, generate_report=False)
            for pm in pkt_models:
                key = (pm.src_ip, pm.dst_ip, int(pm.src_port or 0), int(pm.dst_port or 0), pm.protocol)
                mf = flow_by_key.get(key)
                if mf:
                    db.refresh(mf)
                    pm.predicted_label = mf.predicted_label
                    pm.severity = mf.severity
                    pm.is_suspicious = mf.predicted_label != TrafficLabel.BENIGN.value
            db.commit()

        sess.status = "COMPLETED"
        sess.progress_pct = 100.0
        sess.ended_at = datetime.now(timezone.utc)
        db.commit()

        ws_manager.broadcast_from_thread(
            "session_progress",
            {"session_id": session_id, "status": "COMPLETED", "progress_pct": 100.0, "total_flows": len(flow_models)},
        )
    except Exception as exc:
        db.rollback()
        sess = db.query(CaptureSession).filter(CaptureSession.id == session_id).first()
        if sess:
            sess.status = "FAILED"
            sess.error_message = str(exc)
            sess.ended_at = datetime.now(timezone.utc)
            db.commit()
    finally:
        db.close()


def detect_csv_preset(columns: list[str]) -> str:
    col_set = {c.strip() for c in columns}
    if "Flow Duration" in col_set or "Destination Port" in col_set or "Total Fwd Packets" in col_set:
        return "cic_ids2017"
    if "attack_cat" in col_set or "spkts" in col_set or "dsport" in col_set:
        return "unsw_nb15"
    return "sentinel_standard"


def ingest_csv_dataset(
    db_session_id: str,
    csv_path: str,
    preset: str = "auto",
    column_mapping: Optional[dict[str, str]] = None,
    max_rows: int = 5000,
    is_sample: bool = False,
) -> dict[str, Any]:
    db = SessionLocal()
    try:
        sess = db.query(CaptureSession).filter(CaptureSession.id == db_session_id).first()
        if not sess:
            raise ValueError("Capture session not found")

        sess.status = "PROCESSING"
        sess.progress_pct = 10.0
        db.commit()

        df = pd.read_csv(csv_path, nrows=max_rows)
        df.columns = [str(c).strip() for c in df.columns]

        resolved_preset = detect_csv_preset(list(df.columns)) if preset == "auto" else preset
        col_map = dict(DATASET_PRESETS.get(resolved_preset, DATASET_PRESETS["sentinel_standard"]))
        if column_mapping:
            col_map.update({k: v for k, v in column_mapping.items() if v})

        data_source = DataSourceType.SIMULATED_LAB_SAMPLE.value if is_sample else DataSourceType.DATASET_CSV.value
        sess.data_source = data_source

        def _val(row, field_key: str, default: Any = 0):
            col_name = col_map.get(field_key)
            if col_name and col_name in row and pd.notna(row[col_name]):
                return row[col_name]
            return default

        flow_models: list[NetworkFlow] = []
        gt_pairs: list[tuple[NetworkFlow, str]] = []

        # Track unique ports per src_ip if not explicitly provided
        src_ports_seen: dict[str, set[int]] = {}
        rows_dict = df.to_dict(orient="records")
        for idx, r in enumerate(rows_dict):
            src_ip = str(_val(r, "src_ip", f"10.0.{(idx // 250) % 255}.{(idx % 250) + 1}"))
            dst_ip = str(_val(r, "dst_ip", "192.168.1.10"))
            dst_port = int(pd.to_numeric(_val(r, "dst_port", 80), errors="coerce") or 0)
            src_ports_seen.setdefault(src_ip, set()).add(dst_port)

        for idx, r in enumerate(rows_dict):
            src_ip = str(_val(r, "src_ip", f"10.0.{(idx // 250) % 255}.{(idx % 250) + 1}"))
            dst_ip = str(_val(r, "dst_ip", "192.168.1.10"))
            src_port = int(pd.to_numeric(_val(r, "src_port", 40000 + (idx % 20000)), errors="coerce") or 0)
            dst_port = int(pd.to_numeric(_val(r, "dst_port", 80), errors="coerce") or 0)
            protocol = _protocol_num_to_name(_val(r, "protocol", "TCP"))

            dur_raw = float(pd.to_numeric(_val(r, "duration_sec", 0.5), errors="coerce") or 0.0)
            duration_sec = dur_raw / 1_000_000.0 if (resolved_preset == "cic_ids2017" and dur_raw > 1000) else dur_raw
            packet_count = max(1, int(pd.to_numeric(_val(r, "packet_count", 1), errors="coerce") or 1))
            byte_count = max(0, int(pd.to_numeric(_val(r, "byte_count", packet_count * 64), errors="coerce") or 0))
            pps = float(pd.to_numeric(_val(r, "packets_per_sec", packet_count / max(duration_sec, 0.05)), errors="coerce") or 0.0)
            bps = float(pd.to_numeric(_val(r, "bytes_per_sec", byte_count / max(duration_sec, 0.05)), errors="coerce") or 0.0)
            syn_count = int(pd.to_numeric(_val(r, "syn_count", 0), errors="coerce") or 0)
            ack_count = int(pd.to_numeric(_val(r, "ack_count", 0), errors="coerce") or 0)
            fin_count = int(pd.to_numeric(_val(r, "fin_count", 0), errors="coerce") or 0)
            rst_count = int(pd.to_numeric(_val(r, "rst_count", 0), errors="coerce") or 0)
            uniq_ports = int(
                pd.to_numeric(
                    _val(r, "unique_dst_ports_by_src", len(src_ports_seen.get(src_ip, {dst_port}))),
                    errors="coerce",
                )
                or 1
            )
            avg_size = round(byte_count / max(packet_count, 1), 2)

            features = {
                "protocol": protocol,
                "src_port": src_port,
                "dst_port": dst_port,
                "duration_sec": round(duration_sec, 6),
                "packet_count": packet_count,
                "byte_count": byte_count,
                "packets_per_sec": round(pps, 4),
                "bytes_per_sec": round(bps, 4),
                "avg_packet_size": avg_size,
                "syn_count": syn_count,
                "ack_count": ack_count,
                "fin_count": fin_count,
                "rst_count": rst_count,
                "unique_dst_ports_by_src": uniq_ports,
            }

            fm = NetworkFlow(
                session_id=db_session_id,
                flow_hash=f"csv-{db_session_id[:8]}-{idx}",
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
                duration_sec=round(duration_sec, 6),
                packet_count=packet_count,
                byte_count=byte_count,
                packets_per_sec=round(pps, 4),
                bytes_per_sec=round(bps, 4),
                avg_packet_size=avg_size,
                syn_count=syn_count,
                ack_count=ack_count,
                fin_count=fin_count,
                rst_count=rst_count,
                unique_dst_ports_by_src=uniq_ports,
                data_source=data_source,
                features_json=features,
            )
            db.add(fm)
            flow_models.append(fm)

            raw_lbl = _val(r, "label", None)
            if raw_lbl is None and col_map.get("binary_label"):
                raw_lbl = _val(r, "binary_label", None)
            if raw_lbl is not None and str(raw_lbl).strip() != "":
                gt_pairs.append((fm, normalize_label(raw_lbl)))

        db.flush()
        for fm, gt_lbl in gt_pairs:
            db.add(
                GroundTruthLabel(
                    flow_id=fm.id,
                    session_id=db_session_id,
                    true_label=gt_lbl,
                    source="DATASET_GROUND_TRUTH",
                    notes=f"Imported from CSV ({Path(csv_path).name}, preset={resolved_preset})",
                )
            )

        sess.total_packets = sum(f.packet_count for f in flow_models)
        sess.total_flows = len(flow_models)
        sess.progress_pct = 65.0
        db.commit()

        flow_ids = [f.id for f in flow_models]
        if flow_ids:
            run_swarm_pipeline(db, session_id=db_session_id, flow_ids=flow_ids, generate_report=False)

        sess.status = "COMPLETED"
        sess.progress_pct = 100.0
        sess.ended_at = datetime.now(timezone.utc)
        db.commit()
        return {
            "session_id": db_session_id,
            "preset_used": resolved_preset,
            "flows_imported": len(flow_models),
            "ground_truth_labels_stored": len(gt_pairs),
        }
    except Exception as exc:
        db.rollback()
        sess = db.query(CaptureSession).filter(CaptureSession.id == db_session_id).first()
        if sess:
            sess.status = "FAILED"
            sess.error_message = str(exc)
            db.commit()
        raise
    finally:
        db.close()
