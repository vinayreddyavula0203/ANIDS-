"""
Autonomous Network Intrusion Detection System (ANIDS) - Core Data Models
Team: QUADCORE | AAROHAN 2.0 - Innovative Challenge
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional
import time

@dataclass
class PacketEvent:
    id: str
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str  # TCP, UDP, ICMP, HTTP, DNS
    length: int
    flags: str = ""
    payload_sample: str = ""
    raw_payload_bytes: bytes = b""
    is_blocked: bool = False
    threat_tag: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "timestamp": datetime.fromtimestamp(self.timestamp).strftime("%H:%M:%S.%f")[:-3],
            "raw_time": self.timestamp,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "length": self.length,
            "flags": self.flags,
            "payload_sample": self.payload_sample,
            "is_blocked": self.is_blocked,
            "threat_tag": self.threat_tag
        }

@dataclass
class FlowRecord:
    flow_id: str
    src_ip: str
    dst_ip: str
    protocol: str
    start_time: float
    last_seen: float
    packet_count: int = 0
    byte_count: int = 0
    syn_count: int = 0
    ack_count: int = 0
    rst_count: int = 0
    fin_count: int = 0
    dst_ports: set = field(default_factory=set)
    payload_bytes: bytearray = field(default_factory=bytearray)

    def duration(self) -> float:
        return max(0.001, self.last_seen - self.start_time)

    def packet_rate(self) -> float:
        return self.packet_count / self.duration()

    def byte_rate(self) -> float:
        return self.byte_count / self.duration()

@dataclass
class AlertEvent:
    id: str
    timestamp: float
    src_ip: str
    dst_ip: str
    attack_type: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    engine: str    # SIGNATURE, ANOMALY_ML, HYBRID
    confidence: float  # 0.0 - 1.0
    description: str
    nist_category: str  # e.g., DE.AE-1, RS.MI-1
    mitigation_action: str  # IP_QUARANTINED, TRAFFIC_SEGMENTED, PACKET_DROPPED
    payload_snippet: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "timestamp": datetime.fromtimestamp(self.timestamp).strftime("%H:%M:%S"),
            "raw_time": self.timestamp,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "attack_type": self.attack_type,
            "severity": self.severity,
            "engine": self.engine,
            "confidence": round(self.confidence * 100, 1),
            "description": self.description,
            "nist_category": self.nist_category,
            "mitigation_action": self.mitigation_action,
            "payload_snippet": self.payload_snippet
        }

@dataclass
class MitigationRule:
    ip: str
    reason: str
    severity: str
    blocked_at: float
    expires_at: Optional[float]
    firewall_command: str
    packets_dropped: int = 0

    def is_active(self) -> bool:
        if self.expires_at is None:
            return True
        return time.time() < self.expires_at

    def to_dict(self) -> dict:
        now = time.time()
        remaining = 0 if self.expires_at is None else max(0, int(self.expires_at - now))
        return {
            "ip": self.ip,
            "reason": self.reason,
            "severity": self.severity,
            "blocked_at": datetime.fromtimestamp(self.blocked_at).strftime("%H:%M:%S"),
            "ttl_remaining_seconds": remaining if self.expires_at else "PERMANENT",
            "firewall_command": self.firewall_command,
            "packets_dropped": self.packets_dropped
        }
