"""
Autonomous Network Intrusion Detection System (ANIDS) - Core Packet Pipeline & Engine
Team: QUADCORE | AAROHAN 2.0 - Innovative Challenge
"""

import threading
import time
from collections import deque
from typing import Dict, List, Optional, Tuple
from core.models import PacketEvent, FlowRecord, AlertEvent
from core.signature_engine import SignatureEngine
from core.anomaly_engine import AnomalyEngine
from core.mitigation_engine import MitigationEngine

class PacketEngine:
    def __init__(self):
        self._lock = threading.Lock()
        self.signature_engine = SignatureEngine()
        self.anomaly_engine = AnomalyEngine()
        self.mitigation_engine = MitigationEngine()

        # Telemetry and state buffers
        self.recent_packets: deque[dict] = deque(maxlen=200)
        self.recent_alerts: deque[dict] = deque(maxlen=100)
        self.active_flows: Dict[str, FlowRecord] = {}

        # Aggregate Statistics
        self.total_packets_inspected = 0
        self.total_threats_detected = 0
        self.total_packets_dropped = 0
        self.start_time = time.time()
        self.latency_samples: deque[float] = deque(maxlen=200)
        self.pipeline_stage_hits = {
            "perimeter_filter": 0,
            "flow_aggregator": 0,
            "signature_engine": 0,
            "ml_anomaly_engine": 0,
            "autonomous_mitigation": 0,
        }

        # Throughput monitoring
        self.throughput_history: deque[dict] = deque(maxlen=30)
        self.last_rate_calc_time = time.time()
        self.packet_count_since_last_calc = 0
        self.byte_count_since_last_calc = 0

        # Attack categorization counters
        self.attack_distribution = {
            "SYN Flood": 0,
            "Port Scan": 0,
            "Credential Brute-Force": 0,
            "SQL Injection": 0,
            "Web Exploit / XSS": 0,
            "ICMP Flood": 0,
            "Zero-Day / Exfil": 0
        }

    def _get_flow_key(self, pkt: PacketEvent) -> str:
        return f"{pkt.src_ip}->{pkt.dst_ip}:{pkt.protocol}"

    def process_packet(self, packet: PacketEvent) -> Tuple[bool, Optional[AlertEvent]]:
        """
        Structured Packet Analysis Pipeline:
        1. Fast-Path Perimeter Filter (Check active Quarantine)
        2. Flow Feature Aggregation
        3. Signature-Based Deep Inspection
        4. Behavioral ML Anomaly Evaluation
        5. Autonomous Mitigation Dispatch
        """
        t_start = time.perf_counter()
        with self._lock:
            now = packet.timestamp
            self.total_packets_inspected += 1
            self.packet_count_since_last_calc += 1
            self.byte_count_since_last_calc += packet.length
            self.pipeline_stage_hits["perimeter_filter"] += 1

            # 1. Fast-Path: Autonomous Perimeter Filter
            if self.mitigation_engine.is_ip_blocked(packet.src_ip):
                packet.is_blocked = True
                packet.threat_tag = "AUTONOMOUSLY_BLOCKED"
                self.total_packets_dropped += 1
                self.mitigation_engine.record_dropped_packet(packet.src_ip)
                self.recent_packets.append(packet.to_dict())
                self.latency_samples.append((time.perf_counter() - t_start) * 1000.0)
                return False, None

            # 2. Flow Update
            self.pipeline_stage_hits["flow_aggregator"] += 1
            flow_key = self._get_flow_key(packet)
            flow = self.active_flows.get(flow_key)
            if not flow or (now - flow.last_seen > 10.0):
                flow = FlowRecord(
                    flow_id=flow_key,
                    src_ip=packet.src_ip,
                    dst_ip=packet.dst_ip,
                    protocol=packet.protocol,
                    start_time=now,
                    last_seen=now
                )
                self.active_flows[flow_key] = flow

            flow.last_seen = now
            flow.packet_count += 1
            flow.byte_count += packet.length
            flow.dst_ports.add(packet.dst_port)

            if "S" in packet.flags:
                flow.syn_count += 1
            if "A" in packet.flags:
                flow.ack_count += 1
            if "F" in packet.flags:
                flow.fin_count += 1
            if "R" in packet.flags:
                flow.rst_count += 1

            if packet.raw_payload_bytes:
                if len(flow.payload_bytes) < 4096:
                    flow.payload_bytes.extend(packet.raw_payload_bytes[:512])
            elif packet.payload_sample:
                if len(flow.payload_bytes) < 4096:
                    flow.payload_bytes.extend(packet.payload_sample.encode("utf-8", errors="ignore")[:256])

            alert: Optional[AlertEvent] = None

            # 3. Signature Engine Inspection
            self.pipeline_stage_hits["signature_engine"] += 1
            sig_alert = self.signature_engine.inspect_packet(packet)
            if sig_alert:
                alert = sig_alert

            # 4. Behavioral Anomaly Engine (Triggered periodically or on high-entropy/rate flows)
            if not alert and (flow.packet_count % 3 == 0 or len(flow.dst_ports) > 5):
                self.pipeline_stage_hits["ml_anomaly_engine"] += 1
                ml_alert = self.anomaly_engine.evaluate_flow(flow)
                if ml_alert:
                    alert = ml_alert

            # 5. Autonomous Mitigation & Neutralization
            if alert:
                self.pipeline_stage_hits["autonomous_mitigation"] += 1
                self.total_threats_detected += 1
                packet.is_blocked = True
                packet.threat_tag = alert.attack_type

                # Classify into UI distribution
                self._update_attack_stats(alert.attack_type)

                # Trigger immediate autonomous quarantine
                self.mitigation_engine.execute_mitigation(alert)

                self.recent_alerts.append(alert.to_dict())
                self.recent_packets.append(packet.to_dict())
                self.latency_samples.append((time.perf_counter() - t_start) * 1000.0)
                return False, alert

            # Clean packet passed inspection
            self.recent_packets.append(packet.to_dict())
            self.latency_samples.append((time.perf_counter() - t_start) * 1000.0)
            return True, None

    def _update_attack_stats(self, attack_type: str):
        if "SYN Flood" in attack_type or "DDoS" in attack_type:
            self.attack_distribution["SYN Flood"] += 1
        elif "Port Scan" in attack_type or "Reconnaissance" in attack_type:
            self.attack_distribution["Port Scan"] += 1
        elif "Brute-Force" in attack_type:
            self.attack_distribution["Credential Brute-Force"] += 1
        elif "SQL Injection" in attack_type:
            self.attack_distribution["SQL Injection"] += 1
        elif "XSS" in attack_type or "Traversal" in attack_type or "Scanner" in attack_type:
            self.attack_distribution["Web Exploit / XSS"] += 1
        elif "ICMP" in attack_type:
            self.attack_distribution["ICMP Flood"] += 1
        else:
            self.attack_distribution["Zero-Day / Exfil"] += 1

    def reset_stats(self):
        """Resets live telemetry, alerts, and quarantine rules for a clean demo run."""
        with self._lock:
            self.signature_engine = SignatureEngine()
            self.mitigation_engine = MitigationEngine()
            self.recent_packets.clear()
            self.recent_alerts.clear()
            self.active_flows.clear()
            self.throughput_history.clear()
            self.latency_samples.clear()
            self.total_packets_inspected = 0
            self.total_threats_detected = 0
            self.total_packets_dropped = 0
            self.packet_count_since_last_calc = 0
            self.byte_count_since_last_calc = 0
            self.last_rate_calc_time = time.time()
            self.start_time = time.time()
            for k in self.pipeline_stage_hits:
                self.pipeline_stage_hits[k] = 0
            for k in self.attack_distribution:
                self.attack_distribution[k] = 0

    def update_throughput_stats(self):
        """Calculates packets/sec and KB/sec for telemetry charts."""
        now = time.time()
        elapsed = now - self.last_rate_calc_time
        if elapsed >= 1.0:
            pps = int(self.packet_count_since_last_calc / elapsed)
            kbps = round((self.byte_count_since_last_calc * 8) / (1024 * elapsed), 1)

            self.throughput_history.append({
                "time": time.strftime("%H:%M:%S", time.localtime(now)),
                "pps": pps,
                "kbps": kbps
            })

            self.packet_count_since_last_calc = 0
            self.byte_count_since_last_calc = 0
            self.last_rate_calc_time = now

            # Clean stale flows (>20s)
            stale = [k for k, v in self.active_flows.items() if now - v.last_seen > 20.0]
            for k in stale:
                del self.active_flows[k]

    def get_system_telemetry(self) -> dict:
        """Returns comprehensive telemetry payload for the SOC dashboard."""
        with self._lock:
            self.update_throughput_stats()
            quarantined = self.mitigation_engine.get_active_quarantines()
            uptime_seconds = int(time.time() - self.start_time)
            avg_latency = (
                round(sum(self.latency_samples) / len(self.latency_samples), 3)
                if self.latency_samples
                else 0.0
            )

            return {
                "status": "ONLINE",
                "defense_mode": "AUTONOMOUS_ACTIVE",
                "uptime_seconds": uptime_seconds,
                "metrics": {
                    "total_inspected": self.total_packets_inspected,
                    "threats_neutralized": self.total_threats_detected,
                    "packets_dropped": self.total_packets_dropped,
                    "active_quarantined_ips": len(quarantined),
                    "active_flows": len(self.active_flows),
                    "avg_detection_latency_ms": avg_latency,
                },
                "pipeline_stage_hits": dict(self.pipeline_stage_hits),
                "attack_distribution": dict(self.attack_distribution),
                "throughput_history": list(self.throughput_history),
                "recent_alerts": list(self.recent_alerts)[-25:],
                "recent_packets": list(self.recent_packets)[-45:],
                "active_mitigations": quarantined,
                "ml_model": self.anomaly_engine.get_model_metrics(),
            }
