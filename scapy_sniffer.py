"""
Autonomous Network Intrusion Detection System (ANIDS) - Optional Live Scapy Sniffer
Team: QUADCORE | AAROHAN 2.0 - Innovative Challenge

Captures real packets via Scapy when Npcap/libpcap & privileges are available,
and degrades gracefully to simulated traffic otherwise.
"""

import threading
import time
import uuid
from typing import Optional
from core.models import PacketEvent
from core.packet_engine import PacketEngine


class LivePacketSniffer:
    def __init__(self, engine: PacketEngine):
        self.engine = engine
        self.active = False
        self.available = False
        self.error: Optional[str] = None
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

        try:
            import scapy.all as scapy  # noqa: F401
            self._scapy = scapy
            self.available = True
        except Exception as exc:
            self._scapy = None
            self.available = False
            self.error = f"Scapy unavailable: {exc}"

    def status(self) -> dict:
        return {
            "scapy_installed": self.available,
            "capturing": self.active,
            "mode": "LIVE_PCAP" if self.active else "SIMULATION",
            "message": self.error or ("Live capture active" if self.active else "Ready (requires Npcap/admin on Windows)"),
        }

    def start(self, iface: Optional[str] = None) -> dict:
        if not self.available:
            return {"ok": False, "error": self.error or "Scapy is not available."}
        if self.active:
            return {"ok": True, "mode": "LIVE_PCAP"}

        self._stop_event.clear()
        self.error = None

        def _handle(pkt):
            try:
                if not pkt.haslayer(self._scapy.IP):
                    return
                ip = pkt[self._scapy.IP]
                proto = "OTHER"
                src_port = dst_port = 0
                flags = ""
                raw_bytes = b""

                if pkt.haslayer(self._scapy.TCP):
                    tcp = pkt[self._scapy.TCP]
                    proto = "TCP"
                    src_port = int(tcp.sport)
                    dst_port = int(tcp.dport)
                    flags = str(tcp.flags)
                elif pkt.haslayer(self._scapy.UDP):
                    udp = pkt[self._scapy.UDP]
                    proto = "UDP"
                    src_port = int(udp.sport)
                    dst_port = int(udp.dport)
                elif pkt.haslayer(self._scapy.ICMP):
                    proto = "ICMP"

                if pkt.haslayer(self._scapy.Raw):
                    raw_bytes = bytes(pkt[self._scapy.Raw].load)[:512]
                payload_sample = raw_bytes.decode("utf-8", errors="replace")[:120]

                event = PacketEvent(
                    id=f"LIVE-{uuid.uuid4().hex[:8]}",
                    timestamp=time.time(),
                    src_ip=str(ip.src),
                    dst_ip=str(ip.dst),
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol=proto,
                    length=len(pkt),
                    flags=flags,
                    payload_sample=payload_sample,
                    raw_payload_bytes=raw_bytes,
                )
                self.engine.process_packet(event)
            except Exception:
                pass

        def _run():
            try:
                self.active = True
                self._scapy.sniff(
                    iface=iface,
                    prn=_handle,
                    store=False,
                    stop_filter=lambda _: self._stop_event.is_set(),
                )
            except Exception as exc:
                self.error = f"Live capture stopped (install Npcap / run as Admin): {exc}"
            finally:
                self.active = False

        self._thread = threading.Thread(target=_run, daemon=True)
        self._thread.start()
        time.sleep(0.15)
        if not self.active and self.error:
            return {"ok": False, "error": self.error}
        return {"ok": True, "mode": "LIVE_PCAP"}

    def stop(self) -> dict:
        self._stop_event.set()
        self.active = False
        return {"ok": True, "mode": "SIMULATION"}
