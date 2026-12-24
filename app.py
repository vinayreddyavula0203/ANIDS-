"""
Autonomous Network Intrusion Detection System (ANIDS) - FastAPI SOC Server
Team: QUADCORE | AAROHAN 2.0 - Innovative Challenge
"""

import os
import random
import time
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from core.packet_engine import PacketEngine
from core.traffic_simulator import TrafficSimulator
from core.scapy_sniffer import LivePacketSniffer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")

packet_engine = PacketEngine()
simulator = TrafficSimulator(packet_engine)
sniffer = LivePacketSniffer(packet_engine)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    simulator.start_background_stream()
    yield
    simulator.stop_background_stream()
    sniffer.stop()


app = FastAPI(
    title="ANIDS — Autonomous Network Intrusion Detection System",
    description="Team QUADCORE | AAROHAN 2.0 Innovative Challenge (GRIET)",
    version="1.0.0",
    lifespan=lifespan,
)

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


class ManualBlockRequest(BaseModel):
    ip: str
    reason: Optional[str] = "Manual SOC Admin Quarantine"


class IPRequest(BaseModel):
    ip: str


class AttackRequest(BaseModel):
    attacker_ip: Optional[str] = None


@app.get("/")
async def index():
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))


@app.get("/api/telemetry")
async def get_telemetry():
    data = packet_engine.get_system_telemetry()
    data["capture"] = sniffer.status()
    data["simulator_running"] = simulator.is_running
    return JSONResponse(data)


@app.post("/api/simulator/toggle")
async def toggle_simulator():
    if simulator.is_running:
        simulator.stop_background_stream()
    else:
        simulator.start_background_stream()
    return {"ok": True, "simulator_running": simulator.is_running}


@app.post("/api/capture/toggle")
async def toggle_live_capture():
    if sniffer.active:
        return sniffer.stop()
    return sniffer.start()


@app.post("/api/attack/{attack_type}")
async def inject_attack(attack_type: str, body: Optional[AttackRequest] = None):
    def _rand_attacker(prefix: str) -> str:
        return f"{prefix}.{random.randint(10, 240)}"

    custom_ip = body.attacker_ip if body and body.attacker_ip else None

    if attack_type == "syn_flood":
        ip = custom_ip or _rand_attacker("203.0.113")
        simulator.inject_syn_flood(attacker_ip=ip)
        label = "SYN Flood (DDoS)"
    elif attack_type == "port_scan":
        ip = custom_ip or _rand_attacker("198.51.100")
        simulator.inject_port_scan(attacker_ip=ip)
        label = "Port Scan Reconnaissance"
    elif attack_type == "brute_force":
        ip = custom_ip or _rand_attacker("185.220.101")
        simulator.inject_brute_force(attacker_ip=ip, service="SSH")
        label = "SSH Credential Brute-Force"
    elif attack_type == "sqli":
        ip = custom_ip or _rand_attacker("45.33.32")
        simulator.inject_sqli(attacker_ip=ip)
        label = "SQL Injection (SQLi)"
    elif attack_type == "xss":
        ip = custom_ip or _rand_attacker("185.190.141")
        simulator.inject_xss_traversal(attacker_ip=ip)
        label = "XSS / Path Traversal"
    elif attack_type == "exfiltration":
        ip = custom_ip or _rand_attacker("103.251.167")
        simulator.inject_data_exfiltration(attacker_ip=ip)
        label = "Zero-Day Encrypted Exfiltration"
    elif attack_type == "icmp_flood":
        ip = custom_ip or _rand_attacker("192.0.2")
        simulator.inject_icmp_flood(attacker_ip=ip)
        label = "ICMP Ping Flood"
    else:
        raise HTTPException(status_code=400, detail=f"Unknown attack type: {attack_type}")

    return {"ok": True, "injected": label, "attacker_ip": ip, "timestamp": time.time()}


@app.post("/api/mitigate/block")
async def manual_block(req: ManualBlockRequest):
    ip = req.ip.strip()
    if not ip:
        raise HTTPException(status_code=400, detail="IP address required")
    rule = packet_engine.mitigation_engine.manual_block(ip, req.reason or "Manual SOC Quarantine")
    return {"ok": True, "rule": rule.to_dict()}


@app.post("/api/mitigate/unblock")
async def manual_unblock(req: IPRequest):
    ok = packet_engine.mitigation_engine.manual_unblock(req.ip.strip())
    return {"ok": ok, "ip": req.ip.strip()}


@app.get("/api/mitigation-log")
async def get_mitigation_log():
    return {"entries": list(reversed(packet_engine.mitigation_engine.mitigation_log[-100:]))}


@app.get("/api/export/report")
async def export_incident_report():
    telemetry = packet_engine.get_system_telemetry()
    report = {
        "system": "Autonomous Network Intrusion Detection System (ANIDS)",
        "team": "QUADCORE (Annie, Nikitha, Koushik, Poshak)",
        "event": "AAROHAN 2.0 - Innovative Challenge (GRIET)",
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "framework_alignment": "NIST Cybersecurity Framework (DE.AE, DE.CM, PR.AC, RS.MI)",
        "summary_metrics": telemetry["metrics"],
        "attack_distribution": telemetry["attack_distribution"],
        "ml_model": telemetry["ml_model"],
        "active_quarantines": telemetry["active_mitigations"],
        "incident_mitigation_log": list(reversed(packet_engine.mitigation_engine.mitigation_log)),
        "recent_alerts": telemetry["recent_alerts"],
    }
    return JSONResponse(
        content=report,
        headers={"Content-Disposition": 'attachment; filename="anids_incident_report.json"'},
    )


@app.post("/api/reset")
async def reset_demo():
    packet_engine.reset_stats()
    return {"ok": True, "message": "Telemetry, alerts, and quarantine table reset."}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="127.0.0.1", port=8000, reload=False)
