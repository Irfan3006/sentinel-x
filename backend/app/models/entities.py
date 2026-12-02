from datetime import datetime
from typing import Optional
from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, JSONVariant, TimestampUUIDMixin, utcnow


# 1. roles
class Role(Base, TimestampUUIDMixin):
    __tablename__ = "roles"

    name: Mapped[str] = mapped_column(String(50), unique=True, nullable=False, index=True)
    description: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    permissions: Mapped[dict] = mapped_column(JSONVariant, nullable=False, default=dict)

    users: Mapped[list["User"]] = relationship("User", back_populates="role")


# 2. users
class User(Base, TimestampUUIDMixin):
    __tablename__ = "users"

    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(150), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    role_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("roles.id"), nullable=False)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    role: Mapped["Role"] = relationship("Role", back_populates="users")


# 3. network_interfaces
class NetworkInterface(Base, TimestampUUIDMixin):
    __tablename__ = "network_interfaces"

    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    mac_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    is_up: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_loopback: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_authorized: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    speed_mbps: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    metadata_json: Mapped[dict] = mapped_column(JSONVariant, nullable=False, default=dict)


# 4. capture_sessions
class CaptureSession(Base, TimestampUUIDMixin):
    __tablename__ = "capture_sessions"

    name: Mapped[str] = mapped_column(String(150), nullable=False)
    mode: Mapped[str] = mapped_column(String(32), nullable=False, index=True)  # LIVE_CAPTURE, PCAP_FILE, DATASET_CSV
    data_source: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    interface_id: Mapped[Optional[str]] = mapped_column(
        Uuid(as_uuid=False), ForeignKey("network_interfaces.id"), nullable=True
    )
    interface_name: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    source_filename: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    bpf_filter: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="RUNNING", index=True)
    progress_pct: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    total_packets: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_flows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    benign_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    malicious_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    anomaly_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    ended_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_by: Mapped[Optional[str]] = mapped_column(Uuid(as_uuid=False), ForeignKey("users.id"), nullable=True)
    metadata_json: Mapped[dict] = mapped_column(JSONVariant, nullable=False, default=dict)


# 5. packets (metadata only; payload capture disabled by default)
class Packet(Base, TimestampUUIDMixin):
    __tablename__ = "packets"
    __table_args__ = (
        Index("ix_packets_session_ts", "session_id", "timestamp"),
        Index("ix_packets_src_dst", "src_ip", "dst_ip"),
    )

    session_id: Mapped[str] = mapped_column(
        Uuid(as_uuid=False), ForeignKey("capture_sessions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    packet_number: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    src_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    dst_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    src_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True, index=True)
    dst_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True, index=True)
    protocol: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    length: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    ttl: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    tcp_flags: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    info_summary: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    predicted_label: Mapped[str] = mapped_column(String(32), nullable=False, default="BENIGN", index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="LOW", index=True)
    is_suspicious: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    data_source: Mapped[str] = mapped_column(String(64), nullable=False, default="LIVE_CAPTURE")
    metadata_json: Mapped[dict] = mapped_column(JSONVariant, nullable=False, default=dict)


# 6. network_flows
class NetworkFlow(Base, TimestampUUIDMixin):
    __tablename__ = "network_flows"
    __table_args__ = (
        Index("ix_flows_session_label", "session_id", "predicted_label"),
        Index("ix_flows_src_dst_port", "src_ip", "dst_ip", "dst_port"),
    )

    session_id: Mapped[str] = mapped_column(
        Uuid(as_uuid=False), ForeignKey("capture_sessions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    flow_hash: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    src_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    dst_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    src_port: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    dst_port: Mapped[int] = mapped_column(Integer, nullable=False, default=0, index=True)
    protocol: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    start_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    end_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    duration_sec: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    packet_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    byte_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    packets_per_sec: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    bytes_per_sec: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    avg_packet_size: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    syn_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    ack_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    fin_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    rst_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    unique_dst_ports_by_src: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    predicted_label: Mapped[str] = mapped_column(String(32), nullable=False, default="BENIGN", index=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    anomaly_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="LOW", index=True)
    is_anomaly: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    data_source: Mapped[str] = mapped_column(String(64), nullable=False, default="LIVE_CAPTURE")
    features_json: Mapped[dict] = mapped_column(JSONVariant, nullable=False, default=dict)


# 7. detection_events
class DetectionEvent(Base, TimestampUUIDMixin):
    __tablename__ = "detection_events"
    __table_args__ = (
        Index("ix_detections_sev_status", "severity", "investigation_status"),
    )

    session_id: Mapped[Optional[str]] = mapped_column(
        Uuid(as_uuid=False), ForeignKey("capture_sessions.id", ondelete="SET NULL"), nullable=True, index=True
    )
    flow_id: Mapped[Optional[str]] = mapped_column(
        Uuid(as_uuid=False), ForeignKey("network_flows.id", ondelete="SET NULL"), nullable=True, index=True
    )
    attack_category: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    src_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    dst_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    src_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str] = mapped_column(String(24), nullable=False, default="TCP")
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="MEDIUM", index=True)
    detection_source: Mapped[str] = mapped_column(String(48), nullable=False, default="HYBRID_ENGINE")
    assigned_agent: Mapped[str] = mapped_column(String(64), nullable=False, default="Detection Agent")
    investigation_status: Mapped[str] = mapped_column(String(32), nullable=False, default="OPEN", index=True)
    summary: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    evidence_json: Mapped[dict] = mapped_column(JSONVariant, nullable=False, default=dict)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    reviewed_by: Mapped[Optional[str]] = mapped_column(Uuid(as_uuid=False), ForeignKey("users.id"), nullable=True)
    reviewed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    data_source: Mapped[str] = mapped_column(String(64), nullable=False, default="LIVE_CAPTURE")


# 8. agent_registry
class AgentRegistry(Base, TimestampUUIDMixin):
    __tablename__ = "agent_registry"

    name: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    agent_type: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    role: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="IDLE", index=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    worker_concurrency: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    current_task: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    last_execution_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_duration_ms: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    last_success: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    total_executions: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    config_json: Mapped[dict] = mapped_column(JSONVariant, nullable=False, default=dict)


# 9. agent_tasks
class AgentTask(Base, TimestampUUIDMixin):
    __tablename__ = "agent_tasks"

    agent_id: Mapped[str] = mapped_column(
        Uuid(as_uuid=False), ForeignKey("agent_registry.id", ondelete="CASCADE"), nullable=False, index=True
    )
    session_id: Mapped[Optional[str]] = mapped_column(
        Uuid(as_uuid=False), ForeignKey("capture_sessions.id", ondelete="SET NULL"), nullable=True, index=True
    )
    task_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="PENDING", index=True)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    input_payload: Mapped[dict] = mapped_column(JSONVariant, nullable=False, default=dict)
    output_payload: Mapped[dict] = mapped_column(JSONVariant, nullable=False, default=dict)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[Optional[float]] = mapped_column(Float, nullable=True)


# 10. agent_execution_logs
class AgentExecutionLog(Base, TimestampUUIDMixin):
    __tablename__ = "agent_execution_logs"

    agent_id: Mapped[Optional[str]] = mapped_column(
        Uuid(as_uuid=False), ForeignKey("agent_registry.id", ondelete="SET NULL"), nullable=True, index=True
    )
    task_id: Mapped[Optional[str]] = mapped_column(
        Uuid(as_uuid=False), ForeignKey("agent_tasks.id", ondelete="SET NULL"), nullable=True, index=True
    )
    source_agent: Mapped[str] = mapped_column(String(80), nullable=False)
    target_agent: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)
    level: Mapped[str] = mapped_column(String(16), nullable=False, default="INFO", index=True)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    context_json: Mapped[dict] = mapped_column(JSONVariant, nullable=False, default=dict)
    logged_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


# 11. threat_intelligence
class ThreatIntelligence(Base, TimestampUUIDMixin):
    __tablename__ = "threat_intelligence"

    indicator: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    indicator_type: Mapped[str] = mapped_column(String(32), nullable=False, default="IP")  # IP, DOMAIN, PORT, HASH
    threat_category: Mapped[str] = mapped_column(String(48), nullable=False, default="UNKNOWN")
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="MEDIUM")
    intel_origin: Mapped[str] = mapped_column(
        String(48), nullable=False, default="HEURISTIC_FINDING"
    )  # VERIFIED_LOCAL_INTEL, HISTORICAL_CORRELATION, HEURISTIC_FINDING
    is_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    hit_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    metadata_json: Mapped[dict] = mapped_column(JSONVariant, nullable=False, default=dict)


# 12. labeling_tasks
class LabelingTask(Base, TimestampUUIDMixin):
    __tablename__ = "labeling_tasks"

    flow_id: Mapped[Optional[str]] = mapped_column(
        Uuid(as_uuid=False), ForeignKey("network_flows.id", ondelete="SET NULL"), nullable=True, index=True
    )
    session_id: Mapped[Optional[str]] = mapped_column(
        Uuid(as_uuid=False), ForeignKey("capture_sessions.id", ondelete="SET NULL"), nullable=True, index=True
    )
    features_snapshot: Mapped[dict] = mapped_column(JSONVariant, nullable=False, default=dict)
    predicted_label: Mapped[str] = mapped_column(String(32), nullable=False, default="UNKNOWN", index=True)
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    explanation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    assigned_agent: Mapped[str] = mapped_column(String(80), nullable=False, default="Labeling Agent")
    review_status: Mapped[str] = mapped_column(String(24), nullable=False, default="PENDING", index=True)
    reviewed_by: Mapped[Optional[str]] = mapped_column(Uuid(as_uuid=False), ForeignKey("users.id"), nullable=True)
    reviewed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    history_json: Mapped[list] = mapped_column(JSONVariant, nullable=False, default=list)


# 13. ground_truth_labels (stored separately from predicted labels)
class GroundTruthLabel(Base, TimestampUUIDMixin):
    __tablename__ = "ground_truth_labels"

    labeling_task_id: Mapped[Optional[str]] = mapped_column(
        Uuid(as_uuid=False), ForeignKey("labeling_tasks.id", ondelete="CASCADE"), nullable=True, index=True
    )
    flow_id: Mapped[Optional[str]] = mapped_column(
        Uuid(as_uuid=False), ForeignKey("network_flows.id", ondelete="CASCADE"), nullable=True, index=True
    )
    session_id: Mapped[Optional[str]] = mapped_column(
        Uuid(as_uuid=False), ForeignKey("capture_sessions.id", ondelete="SET NULL"), nullable=True, index=True
    )
    true_label: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(48), nullable=False, default="HUMAN_ANALYST")  # HUMAN_ANALYST, DATASET_GROUND_TRUTH
    labeled_by: Mapped[Optional[str]] = mapped_column(Uuid(as_uuid=False), ForeignKey("users.id"), nullable=True)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


# 14. firewall_rules
class FirewallRule(Base, TimestampUUIDMixin):
    __tablename__ = "firewall_rules"

    target_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    target_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str] = mapped_column(String(24), nullable=False, default="ANY")
    action_type: Mapped[str] = mapped_column(String(32), nullable=False, default="BLOCK_IP")
    direction: Mapped[str] = mapped_column(String(16), nullable=False, default="INBOUND")
    backend_driver: Mapped[str] = mapped_column(String(32), nullable=False, default="simulation")
    is_dry_run: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="PENDING_APPROVAL", index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="HIGH")
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    detection_event_id: Mapped[Optional[str]] = mapped_column(
        Uuid(as_uuid=False), ForeignKey("detection_events.id", ondelete="SET NULL"), nullable=True
    )
    proposed_by_agent: Mapped[str] = mapped_column(String(80), nullable=False, default="Defense Agent")
    approved_by: Mapped[Optional[str]] = mapped_column(Uuid(as_uuid=False), ForeignKey("users.id"), nullable=True)
    approved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    applied_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    command_preview: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    verification_status: Mapped[str] = mapped_column(String(64), nullable=False, default="UNVERIFIED")


# 15. defense_actions
class DefenseAction(Base, TimestampUUIDMixin):
    __tablename__ = "defense_actions"

    rule_id: Mapped[Optional[str]] = mapped_column(
        Uuid(as_uuid=False), ForeignKey("firewall_rules.id", ondelete="SET NULL"), nullable=True, index=True
    )
    action_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    target_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    backend_driver: Mapped[str] = mapped_column(String(32), nullable=False, default="simulation")
    is_dry_run: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    execution_status: Mapped[str] = mapped_column(String(32), nullable=False, default="SUCCESS")
    command_executed: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    output_message: Mapped[str] = mapped_column(Text, nullable=False, default="")
    executed_by: Mapped[Optional[str]] = mapped_column(Uuid(as_uuid=False), ForeignKey("users.id"), nullable=True)
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


# 16. evaluation_results
class EvaluationResult(Base, TimestampUUIDMixin):
    __tablename__ = "evaluation_results"

    name: Mapped[str] = mapped_column(String(150), nullable=False)
    model_id: Mapped[Optional[str]] = mapped_column(
        Uuid(as_uuid=False), ForeignKey("ml_models.id", ondelete="SET NULL"), nullable=True, index=True
    )
    session_id: Mapped[Optional[str]] = mapped_column(
        Uuid(as_uuid=False), ForeignKey("capture_sessions.id", ondelete="SET NULL"), nullable=True, index=True
    )
    evaluation_mode: Mapped[str] = mapped_column(String(24), nullable=False, default="BINARY")  # BINARY, MULTICLASS
    data_source: Mapped[str] = mapped_column(String(64), nullable=False, default="GROUND_TRUTH_VERIFIED")
    sample_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    tp: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    fp: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    tn: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    fn: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    accuracy: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    precision: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    recall: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    f1_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    labels_order: Mapped[list] = mapped_column(JSONVariant, nullable=False, default=list)
    confusion_matrix: Mapped[list] = mapped_column(JSONVariant, nullable=False, default=list)
    per_class_metrics: Mapped[dict] = mapped_column(JSONVariant, nullable=False, default=dict)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")


# 17. ml_models
class MLModel(Base, TimestampUUIDMixin):
    __tablename__ = "ml_models"

    name: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    algorithm: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    artifact_path: Mapped[str] = mapped_column(String(512), nullable=False)
    dataset_source: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    feature_columns: Mapped[list] = mapped_column(JSONVariant, nullable=False, default=list)
    class_labels: Mapped[list] = mapped_column(JSONVariant, nullable=False, default=list)
    hyperparameters: Mapped[dict] = mapped_column(JSONVariant, nullable=False, default=dict)
    training_metrics: Mapped[dict] = mapped_column(JSONVariant, nullable=False, default=dict)
    train_samples: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    test_samples: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    trained_by: Mapped[Optional[str]] = mapped_column(Uuid(as_uuid=False), ForeignKey("users.id"), nullable=True)


# 18. generated_reports
class GeneratedReport(Base, TimestampUUIDMixin):
    __tablename__ = "generated_reports"

    report_code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    session_id: Mapped[Optional[str]] = mapped_column(
        Uuid(as_uuid=False), ForeignKey("capture_sessions.id", ondelete="SET NULL"), nullable=True, index=True
    )
    traffic_source: Mapped[str] = mapped_column(String(128), nullable=False)
    source_identifier: Mapped[str] = mapped_column(String(255), nullable=False, default="All Sessions")
    total_packets: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_flows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    benign_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    malicious_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    anomaly_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    pdf_path: Mapped[str] = mapped_column(String(512), nullable=False)
    summary_json: Mapped[dict] = mapped_column(JSONVariant, nullable=False, default=dict)
    created_by: Mapped[Optional[str]] = mapped_column(Uuid(as_uuid=False), ForeignKey("users.id"), nullable=True)


# 19. audit_logs
class AuditLog(Base, TimestampUUIDMixin):
    __tablename__ = "audit_logs"

    user_id: Mapped[Optional[str]] = mapped_column(Uuid(as_uuid=False), ForeignKey("users.id"), nullable=True, index=True)
    username: Mapped[str] = mapped_column(String(64), nullable=False, default="system")
    action: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="SUCCESS")
    details_json: Mapped[dict] = mapped_column(JSONVariant, nullable=False, default=dict)


# 20. system_settings
class SystemSetting(Base, TimestampUUIDMixin):
    __tablename__ = "system_settings"

    key: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    value_json: Mapped[dict] = mapped_column(JSONVariant, nullable=False, default=dict)
    category: Mapped[str] = mapped_column(String(48), nullable=False, default="general", index=True)
    description: Mapped[str] = mapped_column(String(255), nullable=False, default="")
