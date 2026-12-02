import ipaddress
import platform
import shutil
import subprocess
from typing import Any

from app.core.constants import FirewallActionType


def validate_ip_address(raw_ip: str) -> str:
    try:
        addr = ipaddress.ip_address(raw_ip.strip())
        return str(addr)
    except ValueError as exc:
        raise ValueError(f"Invalid IP address '{raw_ip}': {exc}")


def build_firewall_command(
    driver: str,
    action: str,
    target_ip: str,
    target_port: int | None = None,
    protocol: str = "ANY",
) -> list[str]:
    clean_ip = validate_ip_address(target_ip)
    drv = driver.lower()
    act = action.upper()

    if target_port is not None and not (1 <= int(target_port) <= 65535):
        raise ValueError(f"Invalid port: {target_port}")

    proto = protocol.lower() if protocol and protocol.upper() in {"TCP", "UDP"} else None

    if drv == "ufw":
        if act == FirewallActionType.UNBLOCK_IP.value:
            cmd = ["ufw", "delete", "deny", "from", clean_ip]
        else:
            cmd = ["ufw", "deny", "from", clean_ip, "to", "any"]
            if target_port:
                cmd.extend(["port", str(target_port)])
            if proto:
                cmd.extend(["proto", proto])
        return cmd

    if drv == "iptables":
        flag = "-D" if act == FirewallActionType.UNBLOCK_IP.value else "-A"
        cmd = ["iptables", flag, "INPUT", "-s", clean_ip]
        if proto:
            cmd.extend(["-p", proto])
        if target_port and proto:
            cmd.extend(["--dport", str(target_port)])
        cmd.extend(["-j", "DROP"])
        return cmd

    if drv == "nftables":
        if act == FirewallActionType.UNBLOCK_IP.value:
            return ["nft", "list", "table", "inet", "sentinel_x"]
        return ["nft", "add", "rule", "inet", "sentinel_x", "input", "ip", "saddr", clean_ip, "drop"]

    # Simulation driver representation
    return ["sentinel-sim-fw", act.lower(), "--ip", clean_ip, "--proto", protocol]


def execute_firewall_command(
    driver: str,
    action: str,
    target_ip: str,
    target_port: int | None = None,
    protocol: str = "ANY",
    dry_run: bool = True,
) -> dict[str, Any]:
    cmd = build_firewall_command(driver, action, target_ip, target_port, protocol)
    cmd_str = " ".join(cmd)
    drv = driver.lower()
    os_name = platform.system()

    if dry_run or drv == "simulation":
        mode_tag = "DRY-RUN" if dry_run else "SIMULATION"
        return {
            "success": True,
            "is_dry_run": True,
            "command": cmd_str,
            "verification_status": f"SIMULATED_{mode_tag}_VERIFIED",
            "output": f"[{mode_tag} on {os_name}] Validated command without modifying host kernel firewall: {cmd_str}",
        }

    if os_name != "Linux":
        return {
            "success": False,
            "is_dry_run": True,
            "command": cmd_str,
            "verification_status": "UNSUPPORTED_OS_FALLBACK",
            "output": f"Native {drv} execution is only permitted on authorized Linux hosts (current OS: {os_name}).",
        }

    binary = "nft" if drv == "nftables" else drv
    if not shutil.which(binary):
        return {
            "success": False,
            "is_dry_run": True,
            "command": cmd_str,
            "verification_status": "BINARY_NOT_FOUND",
            "output": f"Firewall binary '{binary}' not found on host.",
        }

    try:
        # Strict shell=False parameterized execution
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, shell=False)
        if proc.returncode == 0:
            return {
                "success": True,
                "is_dry_run": False,
                "command": cmd_str,
                "verification_status": "CONFIRMED_BY_FIREWALL",
                "output": proc.stdout.strip() or f"Command succeeded: {cmd_str}",
            }
        return {
            "success": False,
            "is_dry_run": False,
            "command": cmd_str,
            "verification_status": "FIREWALL_CMD_FAILED",
            "output": proc.stderr.strip() or proc.stdout.strip() or f"Exit code {proc.returncode}",
        }
    except Exception as exc:
        return {
            "success": False,
            "is_dry_run": False,
            "command": cmd_str,
            "verification_status": "EXECUTION_ERROR",
            "output": str(exc),
        }
