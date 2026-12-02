import threading
import time
from typing import Any, Optional
from scapy.all import AsyncSniffer

from app.agents.orchestrator import run_swarm_pipeline
from app.core.config import get_settings
from app.core.constants import DataSourceType, TrafficLabel
from app.database.session import SessionLocal
from app.monitoring.flow_extractor import extract_flows_from_packets
from app.monitoring.packet_parser import parse_scapy_packet
from app.models.entities import CaptureSession, NetworkFlow, NetworkInterface, Packet
from app.websocket.manager import ws_manager


class LiveCaptureManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sniffer: Optional[AsyncSniffer] = None
        self._worker_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._active_session_id: Optional[str] = None
        self._buffer: list[dict[str, Any]] = []
        self._pkt_counter = 0

    def is_running(self) -> bool:
        return self._sniffer is not None and not self._stop_event.is_set()

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "is_running": self.is_running(),
                "active_session_id": self._active_session_id,
                "buffered_packets": len(self._buffer),
                "total_captured_in_run": self._pkt_counter,
            }

    def start(
        self,
        interface_name: str,
        bpf_filter: Optional[str] = None,
        session_name: Optional[str] = None,
        user_id: Optional[str] = None,
    ) -> CaptureSession:
        settings = get_settings()
        with self._lock:
            if self.is_running():
                raise RuntimeError("A live capture session is already running. Stop it before starting a new one.")

            db = SessionLocal()
            try:
                iface = (
                    db.query(NetworkInterface)
                    .filter(NetworkInterface.name == interface_name)
                    .first()
                )
                if not iface:
                    raise ValueError(f"Network interface '{interface_name}' not found")
                if not iface.is_authorized:
                    raise PermissionError(f"Network interface '{interface_name}' is not authorized for monitoring")

                session = CaptureSession(
                    name=session_name or f"Live Capture ({interface_name})",
                    mode="LIVE_CAPTURE",
                    data_source=DataSourceType.LIVE_CAPTURE.value,
                    interface_id=iface.id,
                    interface_name=iface.name,
                    bpf_filter=bpf_filter or None,
                    status="RUNNING",
                    created_by=user_id,
                )
                db.add(session)
                db.commit()
                db.refresh(session)
                session_id = session.id
            finally:
                db.close()

            self._buffer = []
            self._pkt_counter = 0
            self._stop_event.clear()
            self._active_session_id = session_id

            def _on_packet(pkt) -> None:
                if self._stop_event.is_set():
                    return
                if self._pkt_counter >= settings.LIVE_CAPTURE_MAX_PACKETS_PER_SESSION:
                    self._stop_event.set()
                    return
                self._pkt_counter += 1
                parsed = parse_scapy_packet(pkt, packet_number=self._pkt_counter)
                if parsed:
                    with self._lock:
                        self._buffer.append(parsed)

            sniffer_kwargs: dict[str, Any] = {
                "iface": interface_name,
                "prn": _on_packet,
                "store": False,
            }
            if bpf_filter:
                sniffer_kwargs["filter"] = bpf_filter

            self._sniffer = AsyncSniffer(**sniffer_kwargs)
            self._sniffer.start()

            self._worker_thread = threading.Thread(
                target=self._flush_loop,
                args=(session_id,),
                daemon=True,
                name="sentinelx-live-flush",
            )
            self._worker_thread.start()

            db = SessionLocal()
            try:
                return db.query(CaptureSession).filter(CaptureSession.id == session_id).first()
            finally:
                db.close()

    def _flush_loop(self, session_id: str) -> None:
        while not self._stop_event.is_set():
            time.sleep(1.2)
            self._flush_batch(session_id)
        # Final flush on stop
        self._flush_batch(session_id)

    def _flush_batch(self, session_id: str) -> None:
        with self._lock:
            if not self._buffer:
                return
            batch = self._buffer[:]
            self._buffer.clear()

        db = SessionLocal()
        try:
            sess = db.query(CaptureSession).filter(CaptureSession.id == session_id).first()
            if not sess:
                return

            flows_data = extract_flows_from_packets(batch)
            flow_models: list[NetworkFlow] = []
            for fdata in flows_data:
                fmodel = NetworkFlow(
                    session_id=session_id,
                    data_source=DataSourceType.LIVE_CAPTURE.value,
                    **fdata,
                )
                db.add(fmodel)
                flow_models.append(fmodel)
            db.flush()

            flow_by_key = {
                (f.src_ip, f.dst_ip, f.src_port, f.dst_port, f.protocol): f
                for f in flow_models
            }

            pkt_models: list[Packet] = []
            for pdata in batch:
                pmodel = Packet(
                    session_id=session_id,
                    data_source=DataSourceType.LIVE_CAPTURE.value,
                    **pdata,
                )
                db.add(pmodel)
                pkt_models.append(pmodel)

            sess.total_packets += len(pkt_models)
            db.commit()

            # Run event-driven LangGraph pipeline on the new flows
            flow_ids = [f.id for f in flow_models]
            if flow_ids:
                run_swarm_pipeline(db, session_id=session_id, flow_ids=flow_ids, generate_report=False)

                # Update packet labels from evaluated flows
                for pmodel in pkt_models:
                    key = (
                        pmodel.src_ip,
                        pmodel.dst_ip,
                        int(pmodel.src_port or 0),
                        int(pmodel.dst_port or 0),
                        pmodel.protocol,
                    )
                    matched_flow = flow_by_key.get(key)
                    if matched_flow:
                        db.refresh(matched_flow)
                        pmodel.predicted_label = matched_flow.predicted_label
                        pmodel.severity = matched_flow.severity
                        pmodel.is_suspicious = matched_flow.predicted_label != TrafficLabel.BENIGN.value
                db.commit()

            # Push live packet stream to WebSocket subscribers
            ws_manager.broadcast_from_thread(
                "live_traffic",
                {
                    "session_id": session_id,
                    "packets": [
                        {
                            "id": p.id,
                            "packet_number": p.packet_number,
                            "timestamp": p.timestamp.isoformat(),
                            "src_ip": p.src_ip,
                            "dst_ip": p.dst_ip,
                            "src_port": p.src_port,
                            "dst_port": p.dst_port,
                            "protocol": p.protocol,
                            "length": p.length,
                            "predicted_label": p.predicted_label,
                            "severity": p.severity,
                            "is_suspicious": p.is_suspicious,
                            "info_summary": p.info_summary,
                            "data_source": p.data_source,
                        }
                        for p in pkt_models[-25:]
                    ],
                },
            )
        except Exception as exc:
            db.rollback()
            db_err = SessionLocal()
            try:
                sess = db_err.query(CaptureSession).filter(CaptureSession.id == session_id).first()
                if sess:
                    sess.error_message = str(exc)
                    db_err.commit()
            finally:
                db_err.close()
        finally:
            db.close()

    def stop(self) -> Optional[CaptureSession]:
        with self._lock:
            self._stop_event.set()
            sniffer = self._sniffer
            self._sniffer = None
            session_id = self._active_session_id
            self._active_session_id = None

        if sniffer:
            try:
                sniffer.stop()
            except Exception:
                pass
        if self._worker_thread and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=3.0)

        if not session_id:
            return None

        from datetime import datetime, timezone

        db = SessionLocal()
        try:
            sess = db.query(CaptureSession).filter(CaptureSession.id == session_id).first()
            if sess:
                sess.status = "STOPPED"
                sess.ended_at = datetime.now(timezone.utc)
                sess.progress_pct = 100.0
                db.commit()
                db.refresh(sess)
            return sess
        finally:
            db.close()


live_capture_manager = LiveCaptureManager()
