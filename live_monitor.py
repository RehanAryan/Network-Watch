"""Optional metadata-only live network monitoring powered by Scapy."""

from __future__ import annotations

from collections import deque
import ctypes
from datetime import datetime, timezone
import os
from pathlib import Path
import platform
import threading
import time
from typing import Any
import uuid

from config import DEFAULT_DB_PATH, DetectionConfig, load_config
from database import insert_live_flows, upsert_alerts
from flows import Export, Flow
from rules import Alert, scan


def is_admin_user() -> bool:
    """Return True if the current process has Administrator/root privileges."""
    if platform.system() == "Windows":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def check_capture_capability() -> dict[str, Any]:
    """
    Inspect whether live packet capture is available on this host.

    Never simulates or fabricates traffic when capture is unavailable.
    """
    admin = is_admin_user()
    info: dict[str, Any] = {
        "scapy_installed": False,
        "is_admin": admin,
        "npcap_ready": False,
        "available": False,
        "interfaces": [],
        "reason": "",
    }

    try:
        from scapy.all import conf, get_if_list  # type: ignore

        info["scapy_installed"] = True
        try:
            ifaces = list(get_if_list())
            # Prefer human-friendly interface names when Scapy provides conf.ifaces
            friendly: list[str] = []
            if hasattr(conf, "ifaces") and conf.ifaces:
                for iface_obj in conf.ifaces.values():
                    name = getattr(iface_obj, "name", None) or getattr(iface_obj, "description", None)
                    if name and str(name) not in friendly:
                        friendly.append(str(name))
            info["interfaces"] = friendly or ifaces
        except Exception:
            info["interfaces"] = []

        # Probe L2/L3 socket readiness without capturing payloads
        try:
            sock = conf.L2listen()
            sock.close()
            info["npcap_ready"] = True
        except Exception as exc:
            info["npcap_ready"] = False
            if platform.system() == "Windows":
                info["reason"] = (
                    f"Live packet capture socket unavailable ({exc}). "
                    "On Windows 11, live capture requires Npcap (installed with WinPcap API-compatible mode) "
                    "and running the terminal as Administrator."
                )
            else:
                info["reason"] = (
                    f"Live packet capture socket unavailable ({exc}). "
                    "Packet capture typically requires root/sudo privileges or CAP_NET_RAW."
                )
            return info

        if not admin and platform.system() == "Windows":
            info["available"] = True
            info["reason"] = (
                "Capture driver detected, though the process is not running as Administrator; "
                "some interfaces may require elevation."
            )
        else:
            info["available"] = True
            info["reason"] = "Live packet metadata capture is ready."
        return info

    except ImportError as exc:
        info["reason"] = f"Scapy is not installed ({exc}). Install with: pip install scapy"
        return info


def extract_packet_metadata(pkt: Any) -> dict[str, Any] | None:
    """
    Extract ONLY network/transport metadata (IPs, ports, protocol, byte length).

    Explicitly ignores and never stores packet payload contents, credentials, or messages.
    """
    try:
        from scapy.layers.inet import ICMP, IP, TCP, UDP  # type: ignore
        from scapy.layers.inet6 import IPv6  # type: ignore
    except ImportError:
        return None

    src_ip = None
    dst_ip = None
    proto = "OTHER"
    src_port = 0
    dst_port = 0

    if pkt.haslayer(IP):
        ip_layer = pkt[IP]
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
    elif pkt.haslayer(IPv6):
        ip6_layer = pkt[IPv6]
        src_ip = str(ip6_layer.src)
        dst_ip = str(ip6_layer.dst)
    else:
        return None

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        proto = "TCP"
        src_port = int(tcp.sport)
        dst_port = int(tcp.dport)
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        proto = "UDP"
        src_port = int(udp.sport)
        dst_port = int(udp.dport)
    elif pkt.haslayer(ICMP):
        proto = "ICMP"
    else:
        return None

    pkt_len = int(len(pkt))
    now_utc = datetime.now(timezone.utc)
    return {
        "timestamp": now_utc.strftime("%Y-%m-%d %H:%M:%S"),
        "dt": now_utc,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": proto,
        "bytes": pkt_len,
        "packets": 1,
    }


class LiveMonitor:
    """Thread-safe controller for optional real-time packet metadata capture and detection."""

    def __init__(
        self,
        db_path: Path = DEFAULT_DB_PATH,
        *,
        backend_org_id: str | None = None,
        backend_session_factory: Any = None,
    ) -> None:
        self.db_path = db_path
        self.backend_org_id = backend_org_id
        self.backend_session_factory = backend_session_factory
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._recent_rows: deque[dict[str, Any]] = deque(maxlen=2000)
        self._pending_db: list[dict[str, Any]] = []
        self._live_alerts: list[Alert] = []
        self.status: str = "stopped"
        self.last_error: str = ""
        self.session_id: str = ""
        self.interface: str | None = None
        self.packets_seen: int = 0
        self.bytes_seen: int = 0
        self.started_at: datetime | None = None

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive() and not self._stop_event.is_set()

    def start(self, interface: str | None = None, config: DetectionConfig | None = None) -> tuple[bool, str]:
        """Start background metadata-only capture if supported on this host."""
        from config import hosted_mode

        if hosted_mode():
            self.status = "disabled"
            return False, "Live monitoring is disabled on this hosted server. Upload a flow file instead."
        if self.is_running:
            return True, "Live monitoring is already running."

        cap = check_capture_capability()
        if not cap["scapy_installed"]:
            self.last_error = cap["reason"]
            self.status = "unavailable"
            return False, cap["reason"]

        self._stop_event.clear()
        self.last_error = ""
        self.session_id = f"live-{uuid.uuid4().hex[:8]}"
        self.interface = interface if interface and interface != "Default (All)" else None
        self.started_at = datetime.now(timezone.utc)
        self.status = "running"

        active_config = config or load_config(db_path=self.db_path)
        self._thread = threading.Thread(
            target=self._capture_loop,
            args=(active_config,),
            name="network-watch-live-capture",
            daemon=True,
        )
        self._thread.start()
        return True, f"Live capture started (session {self.session_id})."

    def stop(self) -> None:
        """Signal the background capture thread to stop and flush buffered records."""
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        self._flush_and_detect(load_config(db_path=self.db_path))
        if self.status == "running":
            self.status = "stopped"

    def _on_packet(self, pkt: Any) -> None:
        meta = extract_packet_metadata(pkt)
        if meta is None:
            return
        with self._lock:
            self._recent_rows.append(meta)
            self._pending_db.append(meta)
            self.packets_seen += 1
            self.bytes_seen += meta["bytes"]

    def _flush_and_detect(self, config: DetectionConfig) -> None:
        with self._lock:
            batch = list(self._pending_db)
            self._pending_db.clear()
            snapshot = list(self._recent_rows)

        if batch:
            insert_live_flows(batch, session_id=self.session_id, db_path=self.db_path)
            # Mirror into the backend database for the connected organization
            # (live records stay distinguishable via source_type='live').
            if self.backend_org_id and self.backend_session_factory is not None:
                try:
                    from backend.service import insert_live_records

                    _session = self.backend_session_factory()
                    try:
                        insert_live_records(_session, self.backend_org_id, batch)
                    finally:
                        _session.close()
                except Exception:
                    pass  # legacy workspace DB remains the source of truth

        if snapshot:
            flows = [
                Flow(
                    time=item["dt"],
                    src=item["src_ip"],
                    dst=item["dst_ip"],
                    port=item["dst_port"],
                    protocol=item["protocol"],
                    size=item["bytes"],
                    duration=0.0,
                    line=idx,
                    src_port=item["src_port"],
                    packets=item["packets"],
                )
                for idx, item in enumerate(snapshot, start=1)
            ]
            export = Export(
                label=f"live:{self.session_id}",
                records=len(flows),
                flows=flows,
                issues=[],
            )
            detected = scan(export, config=config)
            if detected:
                upsert_alerts(detected, source_dataset=f"live:{self.session_id}", db_path=self.db_path)
                with self._lock:
                    self._live_alerts = detected

    def _capture_loop(self, config: DetectionConfig) -> None:
        try:
            from scapy.all import sniff  # type: ignore
        except ImportError as exc:
            self.last_error = f"Scapy import failed: {exc}"
            self.status = "error"
            return

        last_flush = time.monotonic()
        while not self._stop_event.is_set():
            try:
                sniff(
                    iface=self.interface,
                    prn=self._on_packet,
                    store=False,
                    timeout=1.5,
                    stop_filter=lambda _: self._stop_event.is_set(),
                )
            except (PermissionError, OSError, RuntimeError) as exc:
                self.last_error = (
                    f"Packet capture stopped due to system/permission error: {exc}. "
                    "Ensure Npcap is installed (Windows) and run with Administrator/root privileges."
                )
                self.status = "error"
                break
            except Exception as exc:
                self.last_error = f"Live capture error: {exc}"
                self.status = "error"
                break

            if time.monotonic() - last_flush >= 2.5:
                self._flush_and_detect(config)
                last_flush = time.monotonic()

        self._flush_and_detect(config)
        if self.status == "running":
            self.status = "stopped"

    def snapshot(self) -> dict[str, Any]:
        """Return a thread-safe snapshot of live capture statistics and recent flows."""
        with self._lock:
            rows = [
                {k: v for k, v in item.items() if k != "dt"}
                for item in reversed(self._recent_rows)
            ]
            alerts = list(self._live_alerts)
        return {
            "status": self.status,
            "is_running": self.is_running,
            "session_id": self.session_id,
            "interface": self.interface or "Default (All)",
            "packets_seen": self.packets_seen,
            "bytes_seen": self.bytes_seen,
            "last_error": self.last_error,
            "recent_rows": rows,
            "live_alerts": alerts,
        }
