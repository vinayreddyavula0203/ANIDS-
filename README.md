# ANIDS — Autonomous Network Intrusion Detection System

**Team:** QUADCORE (Annie, Nikitha, Koushik, Poshak)  
**Event:** AAROHAN 2.0 — Innovative Challenge  
**Institution:** Gokaraju Rangaraju Institute of Engineering and Technology (GRIET)  
**Domain:** Cyber Security, Digital Privacy & Online Safety

A working full-stack prototype of an **Autonomous Network Intrusion Detection System (ANIDS)** that continuously inspects packet flows, detects known and zero-day intrusions via a **hybrid Signature + Dual ML Engine**, and **autonomously quarantines hostile IPs** with NIST Cybersecurity Framework (CSF) incident logging and a live offline-ready SOC dashboard.

## Architecture Pipeline

```text
[Packet Capture (Scapy PCAP / Simulator)]
        │
        ▼
[01 Fast-Path Perimeter Filter] ──► Blocked IP? ──► Drop Immediately
        │
        ▼
[02 Flow Feature Aggregator] (rate, byte rate, flags, ports, Shannon entropy)
        │
        ▼
[03 Hybrid Detection Engine]
   ├── Signature Engine (SYN flood, Port scan, ICMP flood, SSH/FTP/RDP brute-force, XSS, Traversal, SQLi)
   └── Dual ML Engine (Pure-NumPy Isolation Forest + Standardized Softmax Classifier)
        │
        ▼
[04 Autonomous Mitigation (NIST RS.MI-1)]
   └── Auto-quarantine IP + generate OS firewall rule (netsh / iptables) + TTL + JSON audit log
        │
        ▼
[05 Real-Time SOC Command Center (FastAPI + HTML5 Canvas Dashboard)]
```

## Key Features

- **Pure-NumPy Dual ML Engine** (`core/anomaly_engine.py`):
  - **Isolation Forest** (unsupervised, 32 random partition trees) trained on normal baseline flows to detect novel zero-day outliers.
  - **Standardized Softmax Classifier** (multi-class logistic regression) classifying `Normal`, `Volumetric DDoS`, `Stealth Reconnaissance`, and `Encrypted Data Exfiltration / C2` (**99.88% test accuracy** on synthetic CICIDS/NSL-KDD-inspired flows).
  - Persists transparently to `core/anids_ml_model.json` (no pickle, no blocked native DLL dependencies).
- **Stateful Signature & DPI Engine** (`core/signature_engine.py`):
  - Sliding-window behavioral detection (SYN flood, port sweep, ICMP flood, SSH/FTP/RDP brute-force) + deep payload inspection (XSS, path traversal, scanner agents, SQL injection).
- **Autonomous Mitigation Engine** (`core/mitigation_engine.py`):
  - Instantly quarantines attacking IPs based on severity TTL (`CRITICAL` = permanent until manual review, `HIGH` = 6 min, `MEDIUM` = 3 min), logs exact `netsh`/`iptables` commands, and drops subsequent packets at the fast-path perimeter filter.
- **Optional Live Scapy Capture** (`core/scapy_sniffer.py`):
  - Captures real packets when Npcap/libpcap & admin privileges are available; degrades gracefully to simulated traffic otherwise.
- **Offline-Ready SOC Dashboard** (`static/`):
  - Zero external CDN dependencies — live KPIs, pipeline stage counters, HTML5 Canvas throughput & threat charts, ML model health panel, 1-click attack injector, alerts & quarantine tables, filterable packet stream, manual block/unblock override, and JSON incident report export.

## Project Structure

```text
anids_prototype/
├── app.py                     # FastAPI server & REST API endpoints
├── core/
│   ├── models.py              # PacketEvent, FlowRecord, AlertEvent, MitigationRule
│   ├── signature_engine.py    # Stateful & DPI signature detection
│   ├── anomaly_engine.py      # Pure-NumPy Isolation Forest + Softmax ML engine
│   ├── mitigation_engine.py   # Autonomous firewall quarantine & NIST CSF logging
│   ├── packet_engine.py       # End-to-end thread-safe inspection pipeline
│   ├── traffic_simulator.py   # Enterprise traffic + 7 live attack injectors
│   └── scapy_sniffer.py       # Optional live PCAP/interface capture hook
├── static/
│   ├── index.html             # Live SOC Command Center UI
│   ├── styles.css             # Responsive dark SOC theme
│   └── app.js                 # Polling, Canvas charts & interactive controls
└── tests/
    └── test_engines.py        # Unit tests for all engines & mitigation pipeline
```

## Quick Start

```powershell
cd C:\Users\FAO\.gemini\antigravity\scratch\anids_prototype
python -m unittest -v tests/test_engines.py
python app.py
```

Open **http://127.0.0.1:8000** in your browser.

## Live Demo Flow (for Judges)

1. Point out the steady normal baseline traffic flowing through the **5-stage pipeline** at sub-millisecond latency.
2. Click **SQL Injection** or **XSS / Traversal** to show instant Deep Payload Inspection (DPI) detection and automatic IP quarantine.
3. Click **SYN Flood (DDoS)** and watch the **Packets Dropped** counter jump as the perimeter filter drops follow-up packets automatically.
4. Click **Zero-Day Exfiltration** to showcase the **Dual ML Anomaly Engine** catching encrypted high-entropy C2 flows (>7.5 bits/byte Shannon entropy).
5. Show the **Active Firewall Quarantines** table with generated `netsh advfirewall` / `iptables` commands and demonstrate manual **Unblock** / **Block**.
6. Click **Export Report** to download a NIST CSF-aligned JSON incident report, or **Reset Demo** before the next judge.
