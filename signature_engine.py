"""
Autonomous Network Intrusion Detection System (ANIDS) - Signature Detection Engine
Team: QUADCORE | AAROHAN 2.0 - Innovative Challenge
"""

import re
import time
from collections import defaultdict, deque
from typing import Dict, List, Optional, Tuple
from core.models import PacketEvent, AlertEvent

class SignatureEngine:
    def __init__(self):
        # Sliding history for rate/stateful analysis (window: 5 seconds)
        self.window_seconds = 5.0
        self.syn_history = defaultdict(deque)        # ip -> deque of timestamps
        self.port_scan_history = defaultdict(deque)  # ip -> deque of (timestamp, dst_port)
        self.icmp_history = defaultdict(deque)       # ip -> deque of timestamps
        self.brute_force_history = defaultdict(deque)# ip -> deque of (timestamp, dst_port)

        # Precompiled regex patterns for deep payload inspection
        self.sqli_patterns = [
            re.compile(r"(\%27|\')\s*(--|#|\%23|\bor\b|\band\b|\bunion\b|\bselect\b|;)", re.IGNORECASE),
            re.compile(r"\b(UNION\s+ALL\s+SELECT|UNION\s+SELECT|SELECT\s+.*\s+FROM)\b", re.IGNORECASE),
            re.compile(r"(\bor\b|\band\b)\s+[\'\"]?\w+[\'\"]?\s*=\s*[\'\"]?\w+", re.IGNORECASE),
            re.compile(r"\b(SLEEP\(\d+\)|BENCHMARK\(\d+|WAITFOR\s+DELAY)\b", re.IGNORECASE),
            re.compile(r"\b(xp_cmdshell|information_schema|load_file)\b", re.IGNORECASE)
        ]

        self.xss_patterns = [
            re.compile(r"<\s*script[^>]*>.*<\s*/\s*script\s*>", re.IGNORECASE),
            re.compile(r"javascript\s*:", re.IGNORECASE),
            re.compile(r"onerror\s*=\s*|onload\s*=\s*|onclick\s*=", re.IGNORECASE),
            re.compile(r"document\.(cookie|location|write)", re.IGNORECASE),
            re.compile(r"alert\(.*\)|prompt\(.*\)|confirm\(.*\)", re.IGNORECASE)
        ]

        self.traversal_patterns = [
            re.compile(r"(\.\./|\.\.\\){2,}", re.IGNORECASE),
            re.compile(r"(/etc/passwd|/windows/win\.ini|/boot\.ini)", re.IGNORECASE),
            re.compile(r"(%2e%2e%2f|%2e%2e/)", re.IGNORECASE)
        ]

        self.suspicious_agents = [
            re.compile(r"(sqlmap|nikto|nmap|masscan|dirbuster|acunetix|nessus)", re.IGNORECASE)
        ]

    def _purge_old_records(self, queue: deque, current_time: float):
        while queue:
            item = queue[0]
            ts = item[0] if isinstance(item, tuple) else item
            if current_time - ts > self.window_seconds:
                queue.popleft()
            else:
                break

    def inspect_packet(self, packet: PacketEvent) -> Optional[AlertEvent]:
        """
        Inspects packet headers, behavioral thresholds, and payload content.
        Returns AlertEvent if a signature is matched, otherwise None.
        """
        now = packet.timestamp
        src_ip = packet.src_ip

        # 1. TCP SYN Flood Detection
        if packet.protocol == "TCP" and "S" in packet.flags and "A" not in packet.flags:
            syn_q = self.syn_history[src_ip]
            self._purge_old_records(syn_q, now)
            syn_q.append(now)
            if len(syn_q) >= 30:  # >30 SYN packets in 5s without handshake
                return AlertEvent(
                    id=f"SIG-SYN-{int(now * 1000)}",
                    timestamp=now,
                    src_ip=src_ip,
                    dst_ip=packet.dst_ip,
                    attack_type="SYN Flood (DDoS Exhaustion)",
                    severity="CRITICAL",
                    engine="SIGNATURE",
                    confidence=0.98,
                    description=f"Rapid SYN flood detected from {src_ip}: {len(syn_q)} requests in <5s.",
                    nist_category="DE.AE-1 (Anomaly & Events)",
                    mitigation_action="IP_QUARANTINED",
                    payload_snippet=f"Flags: {packet.flags}, DstPort: {packet.dst_port}"
                )

        # 2. Port Scan Detection (Horizontal/Vertical Scan)
        if packet.protocol in ["TCP", "UDP"]:
            ps_q = self.port_scan_history[src_ip]
            self._purge_old_records(ps_q, now)
            ps_q.append((now, packet.dst_port))
            distinct_ports = {port for _, port in ps_q}
            if len(distinct_ports) >= 10:  # Scanning >=10 distinct ports in 5s
                return AlertEvent(
                    id=f"SIG-SCAN-{int(now * 1000)}",
                    timestamp=now,
                    src_ip=src_ip,
                    dst_ip=packet.dst_ip,
                    attack_type="Port Scan Reconnaissance",
                    severity="HIGH",
                    engine="SIGNATURE",
                    confidence=0.95,
                    description=f"Port sweep reconnaissance detected from {src_ip} targeting {len(distinct_ports)} ports.",
                    nist_category="DE.CM-1 (Network Monitoring)",
                    mitigation_action="IP_QUARANTINED",
                    payload_snippet=f"Targeted ports sample: {list(distinct_ports)[:6]}"
                )

        # 3. ICMP Ping of Death / Ping Flood
        if packet.protocol == "ICMP":
            icmp_q = self.icmp_history[src_ip]
            self._purge_old_records(icmp_q, now)
            icmp_q.append(now)
            if len(icmp_q) >= 25 or packet.length > 1500:
                return AlertEvent(
                    id=f"SIG-ICMP-{int(now * 1000)}",
                    timestamp=now,
                    src_ip=src_ip,
                    dst_ip=packet.dst_ip,
                    attack_type="ICMP Flood / Ping of Death",
                    severity="HIGH",
                    engine="SIGNATURE",
                    confidence=0.92,
                    description=f"High frequency ICMP flood ({len(icmp_q)} pkts/5s) or oversized packet ({packet.length} bytes).",
                    nist_category="DE.AE-1 (Anomaly & Events)",
                    mitigation_action="IP_QUARANTINED",
                    payload_snippet=f"Packet Size: {packet.length} bytes"
                )

        # 4. Service Brute-Force (SSH 22, FTP 21, RDP 3389)
        if packet.dst_port in [21, 22, 3389]:
            bf_q = self.brute_force_history[src_ip]
            self._purge_old_records(bf_q, now)
            bf_q.append((now, packet.dst_port))
            if len(bf_q) >= 15:
                service_map = {21: "FTP", 22: "SSH", 3389: "RDP"}
                target_service = service_map.get(packet.dst_port, f"Port {packet.dst_port}")
                return AlertEvent(
                    id=f"SIG-BF-{int(now * 1000)}",
                    timestamp=now,
                    src_ip=src_ip,
                    dst_ip=packet.dst_ip,
                    attack_type=f"{target_service} Credential Brute-Force",
                    severity="HIGH",
                    engine="SIGNATURE",
                    confidence=0.94,
                    description=f"Automated authentication brute-force attempt against {target_service} ({len(bf_q)} attempts).",
                    nist_category="PR.AC-5 (Access Control Defense)",
                    mitigation_action="IP_QUARANTINED",
                    payload_snippet=f"Target Port: {packet.dst_port}"
                )

        # 5. Deep Payload Inspection (XSS, Path Traversal, Scanners, SQLi)
        payload = packet.payload_sample
        if payload:
            # Cross-Site Scripting (checked before SQLi so quotes inside JS strings don't misclassify)
            for pattern in self.xss_patterns:
                if pattern.search(payload):
                    return AlertEvent(
                        id=f"SIG-XSS-{int(now * 1000)}",
                        timestamp=now,
                        src_ip=src_ip,
                        dst_ip=packet.dst_ip,
                        attack_type="Cross-Site Scripting (XSS)",
                        severity="MEDIUM",
                        engine="SIGNATURE",
                        confidence=0.91,
                        description=f"Stored or Reflected XSS script payload detected.",
                        nist_category="DE.AE-2 (Security Incident)",
                        mitigation_action="TRAFFIC_SEGMENTED",
                        payload_snippet=payload[:100]
                    )

            # Path Traversal
            for pattern in self.traversal_patterns:
                if pattern.search(payload):
                    return AlertEvent(
                        id=f"SIG-TRAV-{int(now * 1000)}",
                        timestamp=now,
                        src_ip=src_ip,
                        dst_ip=packet.dst_ip,
                        attack_type="Directory Path Traversal",
                        severity="HIGH",
                        engine="SIGNATURE",
                        confidence=0.93,
                        description="Arbitrary file read / directory traversal sequence detected.",
                        nist_category="DE.AE-2 (Security Incident)",
                        mitigation_action="IP_QUARANTINED",
                        payload_snippet=payload[:100]
                    )

            # Known Malicious Security Scanners
            for pattern in self.suspicious_agents:
                if pattern.search(payload):
                    return AlertEvent(
                        id=f"SIG-SCANNER-{int(now * 1000)}",
                        timestamp=now,
                        src_ip=src_ip,
                        dst_ip=packet.dst_ip,
                        attack_type="Automated Vulnerability Scanner Probe",
                        severity="HIGH",
                        engine="SIGNATURE",
                        confidence=0.99,
                        description=f"Known hostile scanner tool signature detected: {pattern.pattern}",
                        nist_category="DE.CM-1 (Network Monitoring)",
                        mitigation_action="IP_QUARANTINED",
                        payload_snippet=payload[:100]
                    )

            # SQL Injection
            for pattern in self.sqli_patterns:
                if pattern.search(payload):
                    return AlertEvent(
                        id=f"SIG-SQLI-{int(now * 1000)}",
                        timestamp=now,
                        src_ip=src_ip,
                        dst_ip=packet.dst_ip,
                        attack_type="SQL Injection (SQLi) Attempt",
                        severity="CRITICAL",
                        engine="SIGNATURE",
                        confidence=0.97,
                        description=f"Malicious SQL query injection sequence detected in application payload.",
                        nist_category="DE.AE-2 (Security Incident)",
                        mitigation_action="IP_QUARANTINED",
                        payload_snippet=payload[:100]
                    )

        return None
