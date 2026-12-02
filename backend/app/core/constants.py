from enum import Enum


class TrafficLabel(str, Enum):
    BENIGN = "BENIGN"
    DOS = "DOS"
    DDOS = "DDOS"
    PORT_SCAN = "PORT_SCAN"
    BRUTE_FORCE = "BRUTE_FORCE"
    BOTNET = "BOTNET"
    WEB_ATTACK = "WEB_ATTACK"
    UNKNOWN = "UNKNOWN"


class SeverityLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AgentStatus(str, Enum):
    IDLE = "IDLE"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    DISABLED = "DISABLED"


class LabelingStatus(str, Enum):
    PENDING = "PENDING"
    PROCESSING = "PROCESSING"
    COMPLETED = "COMPLETED"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    REJECTED = "REJECTED"


class ModuleStatus(str, Enum):
    REAL_IMPLEMENTATION = "REAL IMPLEMENTATION"
    SIMULATION = "SIMULATION"
    NOT_CONFIGURED = "NOT CONFIGURED"
    ERROR = "ERROR"


class DataSourceType(str, Enum):
    LIVE_CAPTURE = "LIVE_CAPTURE"
    PCAP_FILE = "PCAP_FILE"
    DATASET_CSV = "DATASET_CSV"
    SIMULATED_LAB_SAMPLE = "SIMULATED_LAB_SAMPLE"


class RoleName(str, Enum):
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


class FirewallActionType(str, Enum):
    BLOCK_IP = "BLOCK_IP"
    DROP_PACKET = "DROP_PACKET"
    TRAFFIC_FILTER = "TRAFFIC_FILTER"
    UNBLOCK_IP = "UNBLOCK_IP"
    MONITOR_ONLY = "MONITOR_ONLY"


class FirewallRuleStatus(str, Enum):
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    APPLIED = "APPLIED"
    DRY_RUN = "DRY_RUN"
    EXPIRED = "EXPIRED"
    ROLLED_BACK = "ROLLED_BACK"
    FAILED = "FAILED"
