"""
Autonomous Network Intrusion Detection System (ANIDS) - Autonomous Mitigation Engine
Team: QUADCORE | AAROHAN 2.0 - Innovative Challenge
"""

import os
import platform
import time
from typing import Dict, List, Optional
from core.models import AlertEvent, MitigationRule

class MitigationEngine:
    def __init__(self, default_ttl_seconds: int = 180):
        self.default_ttl = default_ttl_seconds
        self.quarantined_ips: Dict[str, MitigationRule] = {}
        self.whitelisted_ips = {"127.0.0.1", "::1", "192.168.1.1", "10.0.0.1"}
        self.mitigation_log: List[dict] = []
        self.os_type = platform.system()

    def generate_firewall_command(self, ip: str) -> str:
        """Generates platform-specific OS firewall rule command."""
        if self.os_type == "Windows":
            return f'netsh advfirewall firewall add rule name="ANIDS_BLOCK_{ip}" dir=in action=block remoteip={ip}'
        else:
            return f'iptables -A INPUT -s {ip} -j DROP'

    def is_ip_blocked(self, ip: str) -> bool:
        """High-speed check if an IP is currently in active quarantine."""
        if ip in self.whitelisted_ips:
            return False

        rule = self.quarantined_ips.get(ip)
        if not rule:
            return False

        if not rule.is_active():
            # Expired TTL -> automatically unblock
            del self.quarantined_ips[ip]
            return False

        return True

    def record_dropped_packet(self, ip: str):
        """Increments dropped packet counter for an active block rule."""
        if ip in self.quarantined_ips:
            self.quarantined_ips[ip].packets_dropped += 1

    def execute_mitigation(self, alert: AlertEvent) -> MitigationRule:
        """
        Autonomously neutralizes the threat based on severity and NIST response protocol.
        """
        ip = alert.src_ip
        now = time.time()

        if ip in self.whitelisted_ips:
            return None

        # Determine quarantine TTL
        if alert.severity == "CRITICAL":
            expires_at = None  # Permanent block until manual review
        elif alert.severity == "HIGH":
            expires_at = now + (self.default_ttl * 2)  # 6 minutes
        else:
            expires_at = now + self.default_ttl  # 3 minutes

        cmd = self.generate_firewall_command(ip)

        rule = MitigationRule(
            ip=ip,
            reason=f"{alert.attack_type} ({alert.engine})",
            severity=alert.severity,
            blocked_at=now,
            expires_at=expires_at,
            firewall_command=cmd,
            packets_dropped=1
        )

        self.quarantined_ips[ip] = rule

        # NIST CSF Response Logging
        incident_entry = {
            "incident_id": f"INC-{int(now * 1000)}",
            "timestamp": alert.timestamp,
            "threat_actor_ip": ip,
            "attack_type": alert.attack_type,
            "nist_function": "RS.MI-1 (Incident Mitigation)",
            "action_executed": "AUTONOMOUS_FIREWALL_BLOCK",
            "rule_command": cmd,
            "status": "NEUTRALIZED",
            "confidence": alert.confidence
        }
        self.mitigation_log.append(incident_entry)
        if len(self.mitigation_log) > 500:
            self.mitigation_log.pop(0)

        return rule

    def manual_unblock(self, ip: str) -> bool:
        """Allows SOC administrator manual override to unblock an IP."""
        if ip in self.quarantined_ips:
            del self.quarantined_ips[ip]
            return True
        return False

    def manual_block(self, ip: str, reason: str = "Manual SOC Admin Quarantine") -> MitigationRule:
        """Allows SOC administrator manual instant quarantine."""
        now = time.time()
        rule = MitigationRule(
            ip=ip,
            reason=reason,
            severity="HIGH",
            blocked_at=now,
            expires_at=now + (self.default_ttl * 2),
            firewall_command=self.generate_firewall_command(ip),
            packets_dropped=0
        )
        self.quarantined_ips[ip] = rule
        return rule

    def get_active_quarantines(self) -> List[dict]:
        """Returns list of currently active quarantine rules, purging expired ones."""
        active = []
        now = time.time()
        expired_ips = []

        for ip, rule in list(self.quarantined_ips.items()):
            if rule.is_active():
                active.append(rule.to_dict())
            else:
                expired_ips.append(ip)

        for ip in expired_ips:
            del self.quarantined_ips[ip]

        return active
