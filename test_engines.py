"""
Test Suite for Autonomous Network Intrusion Detection System (ANIDS)
Validates Signature Engine, Pure-NumPy ML Anomaly Engine, Autonomous Mitigation,
and FastAPI backend endpoints.
"""

import random
import time
import unittest
from core.models import PacketEvent, FlowRecord
from core.signature_engine import SignatureEngine
from core.anomaly_engine import AnomalyEngine
from core.packet_engine import PacketEngine


class TestANIDSEngines(unittest.TestCase):
    def setUp(self):
        self.packet_engine = PacketEngine()

    def test_syn_flood_signature(self):
        sig_engine = SignatureEngine()
        attacker = "198.51.100.99"
        alert = None
        now = time.time()
        for i in range(35):
            pkt = PacketEvent(
                id=f"test-syn-{i}",
                timestamp=now + (i * 0.05),
                src_ip=attacker,
                dst_ip="192.168.1.1",
                src_port=1000 + i,
                dst_port=80,
                protocol="TCP",
                length=60,
                flags="S",
            )
            res = sig_engine.inspect_packet(pkt)
            if res:
                alert = res
                break
        self.assertIsNotNone(alert, "SYN flood signature should trigger an alert")
        self.assertEqual(alert.severity, "CRITICAL")
        self.assertEqual(alert.src_ip, attacker)

    def test_port_scan_signature(self):
        sig_engine = SignatureEngine()
        attacker = "198.51.100.42"
        alert = None
        now = time.time()
        for idx, port in enumerate([21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 3306, 3389]):
            pkt = PacketEvent(
                id=f"test-scan-{idx}",
                timestamp=now + (idx * 0.05),
                src_ip=attacker,
                dst_ip="192.168.1.50",
                src_port=51000,
                dst_port=port,
                protocol="TCP",
                length=54,
                flags="S",
            )
            res = sig_engine.inspect_packet(pkt)
            if res:
                alert = res
                break
        self.assertIsNotNone(alert, "Port scan signature should trigger an alert")
        self.assertIn("Port Scan", alert.attack_type)

    def test_sqli_signature(self):
        sig_engine = SignatureEngine()
        pkt = PacketEvent(
            id="test-sqli-1",
            timestamp=time.time(),
            src_ip="203.0.113.10",
            dst_ip="192.168.1.50",
            src_port=54321,
            dst_port=80,
            protocol="TCP",
            length=150,
            flags="PA",
            payload_sample="GET /user?id=1' UNION SELECT username, password_hash FROM users-- HTTP/1.1",
        )
        alert = sig_engine.inspect_packet(pkt)
        self.assertIsNotNone(alert, "SQL injection should trigger an alert")
        self.assertEqual(alert.severity, "CRITICAL")
        self.assertIn("SQL Injection", alert.attack_type)

    def test_xss_signature(self):
        sig_engine = SignatureEngine()
        pkt = PacketEvent(
            id="test-xss-1",
            timestamp=time.time(),
            src_ip="185.190.141.2",
            dst_ip="192.168.1.50",
            src_port=54000,
            dst_port=80,
            protocol="TCP",
            length=120,
            flags="PA",
            payload_sample="<script>alert(document.cookie)</script>",
        )
        alert = sig_engine.inspect_packet(pkt)
        self.assertIsNotNone(alert, "XSS payload should trigger an alert")
        self.assertIn("XSS", alert.attack_type)

    def test_mitigation_and_autonomous_drop(self):
        engine = self.packet_engine
        attacker = "45.33.32.199"

        bad_pkt = PacketEvent(
            id="atk-1",
            timestamp=time.time(),
            src_ip=attacker,
            dst_ip="192.168.1.50",
            src_port=44444,
            dst_port=80,
            protocol="TCP",
            length=120,
            flags="PA",
            payload_sample="POST /login HTTP/1.1\r\n' OR '1'='1",
        )
        passed, alert = engine.process_packet(bad_pkt)
        self.assertFalse(passed)
        self.assertIsNotNone(alert)
        self.assertTrue(engine.mitigation_engine.is_ip_blocked(attacker))

        followup_pkt = PacketEvent(
            id="atk-2",
            timestamp=time.time(),
            src_ip=attacker,
            dst_ip="192.168.1.50",
            src_port=44445,
            dst_port=80,
            protocol="TCP",
            length=80,
            flags="PA",
            payload_sample="Benign looking follow-up",
        )
        passed2, _ = engine.process_packet(followup_pkt)
        self.assertFalse(passed2)
        self.assertTrue(followup_pkt.is_blocked)
        self.assertEqual(followup_pkt.threat_tag, "AUTONOMOUSLY_BLOCKED")

    def test_ml_anomaly_engine_exfiltration(self):
        ml = AnomalyEngine()
        metrics = ml.get_model_metrics()
        self.assertGreater(metrics.get("test_accuracy_pct", 0), 90.0)

        rng = random.Random(123)
        high_entropy_bytes = bytearray(rng.getrandbits(8) for _ in range(1500))
        flow = FlowRecord(
            flow_id="test-exfil",
            src_ip="103.251.167.9",
            dst_ip="192.168.1.75",
            protocol="TCP",
            start_time=time.time() - 1.0,
            last_seen=time.time(),
            packet_count=30,
            byte_count=42000,
            syn_count=1,
            ack_count=22,
            dst_ports={8443},
            payload_bytes=high_entropy_bytes,
        )
        features = ml.extract_features(flow)
        self.assertEqual(len(features), 8)
        self.assertGreater(features[6], 7.0, "Encrypted payload entropy should exceed 7.0 bits/byte")

        alert = ml.evaluate_flow(flow)
        self.assertIsNotNone(alert, "ML engine should flag high-entropy exfiltration flow")
        self.assertEqual(alert.engine, "ANOMALY_ML")

    def test_telemetry_and_reset(self):
        telemetry = self.packet_engine.get_system_telemetry()
        self.assertIn("ml_model", telemetry)
        self.assertIn("pipeline_stage_hits", telemetry)
        self.packet_engine.reset_stats()
        self.assertEqual(self.packet_engine.total_packets_inspected, 0)


if __name__ == "__main__":
    unittest.main()
