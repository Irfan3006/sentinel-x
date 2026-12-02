from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.constants import AgentStatus, RoleName
from app.core.security import hash_password
from app.database.base import Base
from app.database.session import SessionLocal, engine
from app.models.entities import AgentRegistry, Role, SystemSetting, User


DEFAULT_ROLES = [
    {
        "name": RoleName.ADMIN.value,
        "description": "Full platform administrator with firewall approval and system settings access",
        "permissions": {"all": True, "defense_approve": True, "settings_write": True},
    },
    {
        "name": RoleName.ANALYST.value,
        "description": "SOC analyst with monitoring, PCAP, ML, labeling, and reporting access",
        "permissions": {"monitoring": True, "pcap": True, "labeling": True, "defense_propose": True},
    },
    {
        "name": RoleName.VIEWER.value,
        "description": "Read-only observer for dashboards, alerts, and reports",
        "permissions": {"read_only": True},
    },
]

DEFAULT_AGENTS = [
    {
        "name": "Traffic Collector Agent",
        "agent_type": "collector",
        "role": "Packet capture, PCAP ingestion, flow extraction, and traffic normalization",
        "description": "Collects network traffic from authorized interfaces or PCAP/CSV files and constructs normalized 5-tuple flow telemetry.",
        "worker_concurrency": 2,
    },
    {
        "name": "Detection Agent",
        "agent_type": "detection",
        "role": "Anomaly detection, heuristic signature checks, Suricata correlation, and ML scoring",
        "description": "Analyzes flows and packets for port scans, DoS/DDoS, brute-force, web attacks, and anomalies with severity & evidence.",
        "worker_concurrency": 4,
    },
    {
        "name": "Labeling Agent",
        "agent_type": "labeling",
        "role": "Traffic classification, confidence scoring, explanation, and ground-truth task management",
        "description": "Assigns canonical labels (BENIGN, DOS, DDOS, PORT_SCAN, BRUTE_FORCE, BOTNET, WEB_ATTACK, UNKNOWN) and creates analyst review tasks.",
        "worker_concurrency": 2,
    },
    {
        "name": "Threat Intelligence Agent",
        "agent_type": "threat_intel",
        "role": "Local threat intelligence correlation and historical recurrence analysis",
        "description": "Correlates suspicious IPs, ports, and indicators against local threat intelligence records and prior incidents without fabricating OSINT.",
        "worker_concurrency": 2,
    },
    {
        "name": "Defense Agent",
        "agent_type": "defense",
        "role": "Mitigation evaluation, firewall proposal generation, dry-run checks, and controlled execution",
        "description": "Generates controlled firewall mitigation proposals requiring admin approval by default and honoring dry-run/TTL safety guards.",
        "worker_concurrency": 1,
    },
    {
        "name": "Reporting Agent",
        "agent_type": "reporting",
        "role": "Multi-agent result aggregation, metric calculation, and PDF incident reporting",
        "description": "Aggregates traffic statistics, detection evidence, defense actions, and evaluation matrices into downloadable ReportLab PDF reports.",
        "worker_concurrency": 1,
    },
]

DEFAULT_SETTINGS = [
    ("firewall_backend", {"value": "simulation"}, "defense", "Active firewall driver (simulation, ufw, nftables, iptables)"),
    ("firewall_dry_run", {"value": True}, "defense", "Run firewall commands in non-destructive dry-run mode by default"),
    ("firewall_require_approval", {"value": True}, "defense", "Require explicit admin approval before applying firewall rules"),
    ("firewall_default_ttl_minutes", {"value": 60}, "defense", "Default automatic expiration duration in minutes for temporary IP blocks"),
    ("max_swarm_workers", {"value": 12}, "agents", "Maximum configurable worker concurrency across the multi-agent swarm"),
    ("capture_payload_enabled", {"value": False}, "monitoring", "Optional packet payload snippet capture (disabled by default for privacy)"),
    ("suricata_eve_log_path", {"value": ""}, "detection", "Path to Suricata eve.json alert file if configured"),
]


def seed_database(db: Session) -> None:
    settings = get_settings()

    roles_by_name = {}
    for role_def in DEFAULT_ROLES:
        role = db.query(Role).filter(Role.name == role_def["name"]).first()
        if not role:
            role = Role(**role_def)
            db.add(role)
            db.flush()
        roles_by_name[role.name] = role

    admin_user = db.query(User).filter(User.username == settings.SEED_ADMIN_USERNAME).first()
    if not admin_user:
        admin_user = User(
            username=settings.SEED_ADMIN_USERNAME,
            email=settings.SEED_ADMIN_EMAIL,
            full_name="SENTINEL-X Administrator",
            hashed_password=hash_password(settings.SEED_ADMIN_PASSWORD),
            role_id=roles_by_name[RoleName.ADMIN.value].id,
            is_active=True,
        )
        db.add(admin_user)

    for agent_def in DEFAULT_AGENTS:
        agent = db.query(AgentRegistry).filter(AgentRegistry.name == agent_def["name"]).first()
        if not agent:
            agent = AgentRegistry(
                name=agent_def["name"],
                agent_type=agent_def["agent_type"],
                role=agent_def["role"],
                description=agent_def["description"],
                status=AgentStatus.IDLE.value,
                is_enabled=True,
                worker_concurrency=agent_def["worker_concurrency"],
            )
            db.add(agent)

    for key, val, category, desc in DEFAULT_SETTINGS:
        existing = db.query(SystemSetting).filter(SystemSetting.key == key).first()
        if not existing:
            db.add(SystemSetting(key=key, value_json=val, category=category, description=desc))

    db.commit()


def init_db() -> None:
    import app.models  # noqa: F401
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()
