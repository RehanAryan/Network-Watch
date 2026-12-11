"""External Threat Intelligence API clients, caching, rate limiting, and alert correlation."""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network
import os
from pathlib import Path
import re
import threading
import time
from typing import Any

from dotenv import load_dotenv
import requests

from config import DEFAULT_DB_PATH, DetectionConfig
from database import (
    get_threat_intel_cache,
    save_threat_intel_cache,
    update_alert_intelligence,
)

# Load .env once if present without overriding already-exported environment variables
load_dotenv(override=False)

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_iso(dt: datetime | None = None) -> str:
    return (dt or _utc_now()).strftime("%Y-%m-%d %H:%M:%S")


def _env_bool(name: str, default: bool) -> bool:
    val = os.getenv(name)
    if val is None or not val.strip():
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def get_api_credentials() -> dict[str, str]:
    """Read threat intelligence credentials (never hardcoded, never shown).

    Local mode: environment / ``.env``. Hosted mode: the host's secret store
    (Streamlit ``st.secrets``) takes precedence — users never see or type keys.
    """
    load_dotenv(override=False)
    creds = {
        "abuseipdb": os.getenv("ABUSEIPDB_API_KEY", "").strip(),
        "virustotal": os.getenv("VIRUSTOTAL_API_KEY", "").strip(),
        "ipinfo": os.getenv("IPINFO_TOKEN", "").strip(),
        "otx": os.getenv("ALIENVAULT_OTX_API_KEY", "").strip(),
    }
    try:
        from config import hosted_mode

        if hosted_mode():
            import streamlit as st

            secret_values = {
                "abuseipdb": st.secrets.get("ABUSEIPDB_API_KEY", ""),
                "virustotal": st.secrets.get("VIRUSTOTAL_API_KEY", ""),
                "ipinfo": st.secrets.get("IPINFO_TOKEN", ""),
                "otx": st.secrets.get("ALIENVAULT_OTX_API_KEY", ""),
            }
            for key, value in secret_values.items():
                if str(value or "").strip():
                    creds[key] = str(value).strip()
    except Exception:
        pass
    return creds


def credential_status_summary(config: DetectionConfig | None = None) -> dict[str, dict[str, Any]]:
    """Return non-secret configuration/credential status for each provider."""
    creds = get_api_credentials()
    cfg = config or DetectionConfig()
    return {
        "AbuseIPDB": {
            "enabled": cfg.enable_abuseipdb and _env_bool("ENABLE_ABUSEIPDB", True),
            "configured": bool(creds["abuseipdb"]),
            "env_var": "ABUSEIPDB_API_KEY",
        },
        "VirusTotal": {
            "enabled": cfg.enable_virustotal and _env_bool("ENABLE_VIRUSTOTAL", True),
            "configured": bool(creds["virustotal"]),
            "env_var": "VIRUSTOTAL_API_KEY",
        },
        "IPinfo": {
            "enabled": cfg.enable_ipinfo and _env_bool("ENABLE_IPINFO", True),
            "configured": bool(creds["ipinfo"]),
            "env_var": "IPINFO_TOKEN",
        },
        "AlienVault OTX": {
            "enabled": cfg.enable_otx and _env_bool("ENABLE_ALIENVAULT_OTX", True),
            "configured": bool(creds["otx"]),
            "env_var": "ALIENVAULT_OTX_API_KEY",
        },
    }


def classify_indicator(indicator: str, internal_cidr: str = "10.42.0.0/16") -> dict[str, Any]:
    """
    Validate an IP address or domain and check whether external querying is permitted.

    Private, loopback, reserved, multicast, link-local, documentation/non-global, and
    internal campus IPs are never sent to external threat intelligence APIs.
    """
    cleaned = (indicator or "").strip()
    if not cleaned:
        return {"valid": False, "kind": "invalid", "public": False, "reason": "Empty indicator"}

    try:
        ip_obj = ip_address(cleaned)
        internal_net = ip_network(internal_cidr, strict=False)
        if ip_obj in internal_net:
            return {
                "valid": True,
                "kind": "ip",
                "public": False,
                "normalized": str(ip_obj),
                "reason": f"Internal network IP ({internal_cidr}) — not queried externally",
            }
        if ip_obj.is_loopback:
            return {
                "valid": True,
                "kind": "ip",
                "public": False,
                "normalized": str(ip_obj),
                "reason": "Loopback IP — not queried externally",
            }
        if ip_obj.is_private or ip_obj.is_reserved or ip_obj.is_multicast or ip_obj.is_link_local or ip_obj.is_unspecified or not ip_obj.is_global:
            return {
                "valid": True,
                "kind": "ip",
                "public": False,
                "normalized": str(ip_obj),
                "reason": "Private, reserved, or non-global/documentation IP — not queried externally",
            }
        return {
            "valid": True,
            "kind": "ip",
            "public": True,
            "normalized": str(ip_obj),
            "version": ip_obj.version,
            "reason": "Public routable IP",
        }
    except ValueError:
        pass

    # Check domain name (skip obvious local hostnames without TLD or .local/.internal)
    lowered = cleaned.lower().rstrip(".")
    if DOMAIN_RE.match(lowered) and not lowered.endswith((".local", ".internal", ".localhost", ".lan")):
        return {
            "valid": True,
            "kind": "domain",
            "public": True,
            "normalized": lowered,
            "reason": "Public domain name",
        }

    return {
        "valid": False,
        "kind": "invalid",
        "public": False,
        "reason": f"'{cleaned}' is neither a valid IP address nor a valid public domain",
    }


@dataclass
class ProviderResult:
    """Standardized response envelope returned by every threat intelligence client."""

    provider: str
    status: str  # ok, missing_key, disabled, rate_limited, timeout, unavailable, invalid_input, malformed_response, error
    http_status: int | None = None
    message: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    link: str = ""
    checked_at: str = field(default_factory=_utc_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class RateLimiter:
    """Thread-safe per-provider sliding-window rate limiter with HTTP 429 cooldown support."""

    def __init__(self, max_per_minute: int = 20) -> None:
        self.max_per_minute = max(1, int(max_per_minute))
        self._lock = threading.Lock()
        self._calls: dict[str, deque[float]] = {}
        self._cooldown_until: dict[str, float] = {}

    def allow(self, provider: str) -> tuple[bool, str]:
        now = time.monotonic()
        with self._lock:
            cooldown = self._cooldown_until.get(provider, 0.0)
            if now < cooldown:
                wait_s = max(1, int(cooldown - now))
                return False, f"Provider cooldown active after HTTP 429 ({wait_s}s remaining)"

            dq = self._calls.setdefault(provider, deque())
            cutoff = now - 60.0
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= self.max_per_minute:
                return False, f"Local rate limit reached ({self.max_per_minute} req/min for {provider})"
            dq.append(now)
            return True, ""

    def trigger_cooldown(self, provider: str, seconds: float = 60.0) -> None:
        with self._lock:
            self._cooldown_until[provider] = time.monotonic() + max(5.0, float(seconds))


class BaseThreatClient:
    """Shared HTTP request, timeout, rate-limit, and error-handling wrapper."""

    provider_name: str = "Base"

    def __init__(
        self,
        api_key: str,
        *,
        timeout: float = 8.0,
        rate_limiter: RateLimiter | None = None,
        session: requests.Session | None = None,
    ) -> None:
        self.api_key = (api_key or "").strip()
        self.timeout = float(timeout)
        self.rate_limiter = rate_limiter or RateLimiter()
        self.session = session or requests.Session()

    def _request_json(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        link: str = "",
    ) -> tuple[dict[str, Any] | None, ProviderResult | None]:
        if not self.api_key:
            return None, ProviderResult(
                provider=self.provider_name,
                status="missing_key",
                message=f"{self.provider_name} API key is not configured.",
                link=link,
            )

        allowed, limit_msg = self.rate_limiter.allow(self.provider_name)
        if not allowed:
            return None, ProviderResult(
                provider=self.provider_name,
                status="rate_limited",
                http_status=429,
                message=limit_msg,
                link=link,
            )

        try:
            resp = self.session.get(
                url,
                headers=headers or {},
                params=params,
                timeout=self.timeout,
            )
        except requests.Timeout:
            return None, ProviderResult(
                provider=self.provider_name,
                status="timeout",
                message=f"{self.provider_name} request timed out after {self.timeout:.1f}s.",
                link=link,
            )
        except requests.RequestException as exc:
            return None, ProviderResult(
                provider=self.provider_name,
                status="unavailable",
                message=f"{self.provider_name} service unreachable: {exc}",
                link=link,
            )

        if resp.status_code == 429:
            retry_after = 60.0
            try:
                retry_after = float(resp.headers.get("Retry-After", 60.0))
            except (TypeError, ValueError):
                retry_after = 60.0
            self.rate_limiter.trigger_cooldown(self.provider_name, retry_after)
            return None, ProviderResult(
                provider=self.provider_name,
                status="rate_limited",
                http_status=429,
                message=f"{self.provider_name} rate limit exceeded (HTTP 429).",
                link=link,
            )

        if resp.status_code in (401, 403):
            return None, ProviderResult(
                provider=self.provider_name,
                status="error",
                http_status=resp.status_code,
                message=f"{self.provider_name} rejected credentials (HTTP {resp.status_code}).",
                link=link,
            )

        if resp.status_code == 404:
            return None, ProviderResult(
                provider=self.provider_name,
                status="ok",
                http_status=404,
                message=f"No record found in {self.provider_name}.",
                data={},
                link=link,
            )

        if resp.status_code >= 500:
            return None, ProviderResult(
                provider=self.provider_name,
                status="unavailable",
                http_status=resp.status_code,
                message=f"{self.provider_name} returned server error HTTP {resp.status_code}.",
                link=link,
            )

        if resp.status_code >= 400:
            return None, ProviderResult(
                provider=self.provider_name,
                status="error",
                http_status=resp.status_code,
                message=f"{self.provider_name} returned HTTP {resp.status_code}.",
                link=link,
            )

        try:
            payload = resp.json()
        except ValueError:
            return None, ProviderResult(
                provider=self.provider_name,
                status="malformed_response",
                http_status=resp.status_code,
                message=f"{self.provider_name} returned invalid JSON.",
                link=link,
            )

        if not isinstance(payload, dict):
            return None, ProviderResult(
                provider=self.provider_name,
                status="malformed_response",
                http_status=resp.status_code,
                message=f"{self.provider_name} returned unexpected JSON structure.",
                link=link,
            )

        return payload, None


class AbuseIPDBClient(BaseThreatClient):
    """Client for AbuseIPDB v2 IP reputation check API."""

    provider_name = "AbuseIPDB"
    BASE_URL = "https://api.abuseipdb.com/api/v2/check"

    def check_ip(self, ip: str) -> ProviderResult:
        link = f"https://www.abuseipdb.com/check/{ip}"
        payload, err = self._request_json(
            self.BASE_URL,
            headers={"Key": self.api_key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": ""},
            link=link,
        )
        if err is not None:
            return err

        raw = payload.get("data") if isinstance(payload, dict) else None
        if not isinstance(raw, dict):
            return ProviderResult(
                provider=self.provider_name,
                status="malformed_response",
                http_status=200,
                message="AbuseIPDB response missing 'data' object.",
                link=link,
            )

        try:
            score = int(raw.get("abuseConfidenceScore", 0))
            total_reports = int(raw.get("totalReports", 0))
        except (TypeError, ValueError):
            return ProviderResult(
                provider=self.provider_name,
                status="malformed_response",
                http_status=200,
                message="AbuseIPDB returned non-numeric score/report counts.",
                link=link,
            )

        data = {
            "abuse_confidence_score": score,
            "total_reports": total_reports,
            "num_distinct_users": int(raw.get("numDistinctUsers", 0) or 0),
            "country_code": raw.get("countryCode") or "",
            "country_name": raw.get("countryName") or raw.get("countryCode") or "",
            "isp": raw.get("isp") or "",
            "domain": raw.get("domain") or "",
            "usage_type": raw.get("usageType") or "",
            "is_whitelisted": bool(raw.get("isWhitelisted", False)),
            "is_tor": bool(raw.get("isTor", False)),
            "last_reported_at": raw.get("lastReportedAt") or "",
        }
        return ProviderResult(
            provider=self.provider_name,
            status="ok",
            http_status=200,
            message=f"Abuse score {score}% ({total_reports} report(s))",
            data=data,
            link=link,
        )


class VirusTotalClient(BaseThreatClient):
    """Client for VirusTotal v3 IP address and domain threat analysis API."""

    provider_name = "VirusTotal"
    BASE_URL = "https://www.virustotal.com/api/v3"

    def _parse_vt_object(self, payload: dict[str, Any], link: str) -> ProviderResult:
        obj = payload.get("data")
        if not isinstance(obj, dict) or not isinstance(obj.get("attributes"), dict):
            return ProviderResult(
                provider=self.provider_name,
                status="malformed_response",
                http_status=200,
                message="VirusTotal response missing 'data.attributes'.",
                link=link,
            )

        attrs = obj["attributes"]
        stats = attrs.get("last_analysis_stats") or {}
        if not isinstance(stats, dict):
            return ProviderResult(
                provider=self.provider_name,
                status="malformed_response",
                http_status=200,
                message="VirusTotal response has malformed 'last_analysis_stats'.",
                link=link,
            )

        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        harmless = int(stats.get("harmless", 0) or 0)
        undetected = int(stats.get("undetected", 0) or 0)
        timeout_cnt = int(stats.get("timeout", 0) or 0)

        data = {
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "timeout": timeout_cnt,
            "reputation": int(attrs.get("reputation", 0) or 0),
            "as_owner": attrs.get("as_owner") or "",
            "asn": str(attrs.get("asn") or ""),
            "country": attrs.get("country") or "",
            "network": attrs.get("network") or "",
        }
        return ProviderResult(
            provider=self.provider_name,
            status="ok",
            http_status=200,
            message=f"VT stats: {malicious} malicious, {suspicious} suspicious, {harmless} harmless",
            data=data,
            link=link,
        )

    def check_ip(self, ip: str) -> ProviderResult:
        link = f"https://www.virustotal.com/gui/ip-address/{ip}"
        payload, err = self._request_json(
            f"{self.BASE_URL}/ip_addresses/{ip}",
            headers={"x-apikey": self.api_key, "Accept": "application/json"},
            link=link,
        )
        if err is not None:
            return err
        return self._parse_vt_object(payload, link)

    def check_domain(self, domain: str) -> ProviderResult:
        link = f"https://www.virustotal.com/gui/domain/{domain}"
        payload, err = self._request_json(
            f"{self.BASE_URL}/domains/{domain}",
            headers={"x-apikey": self.api_key, "Accept": "application/json"},
            link=link,
        )
        if err is not None:
            return err
        return self._parse_vt_object(payload, link)


class IPinfoClient(BaseThreatClient):
    """Client for IPinfo geolocation, ISP, and ASN lookup API."""

    provider_name = "IPinfo"
    BASE_URL = "https://ipinfo.io"

    def check_ip(self, ip: str) -> ProviderResult:
        link = f"https://ipinfo.io/{ip}"
        payload, err = self._request_json(
            f"{self.BASE_URL}/{ip}/json",
            headers={"Authorization": f"Bearer {self.api_key}", "Accept": "application/json"},
            link=link,
        )
        if err is not None:
            return err

        if not isinstance(payload, dict) or ("ip" not in payload and "country" not in payload and "bogon" not in payload):
            return ProviderResult(
                provider=self.provider_name,
                status="malformed_response",
                http_status=200,
                message="IPinfo response missing expected geolocation fields.",
                link=link,
            )

        org_raw = str(payload.get("org") or "").strip()
        asn = ""
        isp = org_raw
        if org_raw.startswith("AS"):
            parts = org_raw.split(" ", 1)
            asn = parts[0]
            isp = parts[1].strip() if len(parts) > 1 else ""

        loc_raw = str(payload.get("loc") or "").strip()
        lat, lon = None, None
        if "," in loc_raw:
            try:
                lat_s, lon_s = loc_raw.split(",", 1)
                lat = float(lat_s)
                lon = float(lon_s)
            except ValueError:
                lat, lon = None, None

        data = {
            "country": payload.get("country") or "",
            "region": payload.get("region") or "",
            "city": payload.get("city") or "",
            "loc": loc_raw,
            "lat": lat,
            "lon": lon,
            "org": org_raw,
            "asn": asn,
            "isp": isp,
            "hostname": payload.get("hostname") or "",
            "timezone": payload.get("timezone") or "",
        }
        loc_desc = ", ".join(p for p in (data["city"], data["region"], data["country"]) if p) or "Unknown location"
        return ProviderResult(
            provider=self.provider_name,
            status="ok",
            http_status=200,
            message=f"{loc_desc} ({org_raw or 'Unknown ISP'})",
            data=data,
            link=link,
        )


class AlienVaultOTXClient(BaseThreatClient):
    """Client for AlienVault OTX Open Threat Exchange indicator API."""

    provider_name = "AlienVault OTX"
    BASE_URL = "https://otx.alienvault.com/api/v1/indicators"

    def _check_endpoint(self, url: str, link: str) -> ProviderResult:
        payload, err = self._request_json(
            url,
            headers={"X-OTX-API-KEY": self.api_key, "Accept": "application/json"},
            link=link,
        )
        if err is not None:
            return err

        if not isinstance(payload, dict):
            return ProviderResult(
                provider=self.provider_name,
                status="malformed_response",
                http_status=200,
                message="AlienVault OTX returned invalid structure.",
                link=link,
            )

        pulse_info = payload.get("pulse_info") or {}
        if not isinstance(pulse_info, dict):
            return ProviderResult(
                provider=self.provider_name,
                status="malformed_response",
                http_status=200,
                message="AlienVault OTX response has malformed 'pulse_info'.",
                link=link,
            )

        pulses = pulse_info.get("pulses") or []
        pulse_count = int(pulse_info.get("count", len(pulses) if isinstance(pulses, list) else 0) or 0)
        pulse_names: list[str] = []
        tags: list[str] = []
        if isinstance(pulses, list):
            for p in pulses[:8]:
                if isinstance(p, dict):
                    if p.get("name"):
                        pulse_names.append(str(p["name"]))
                    for tag in p.get("tags") or []:
                        if str(tag) not in tags:
                            tags.append(str(tag))

        data = {
            "pulse_count": pulse_count,
            "pulse_names": pulse_names,
            "tags": tags[:12],
            "reputation": payload.get("reputation", 0),
            "country_name": payload.get("country_name") or payload.get("country_code") or "",
            "asn": payload.get("asn") or "",
        }
        return ProviderResult(
            provider=self.provider_name,
            status="ok",
            http_status=200,
            message=f"{pulse_count} threat pulse(s) associated",
            data=data,
            link=link,
        )

    def check_ip(self, ip: str) -> ProviderResult:
        ip_ver = "IPv6" if ip_address(ip).version == 6 else "IPv4"
        link = f"https://otx.alienvault.com/indicator/ip/{ip}"
        return self._check_endpoint(f"{self.BASE_URL}/{ip_ver}/{ip}/general", link)

    def check_domain(self, domain: str) -> ProviderResult:
        link = f"https://otx.alienvault.com/indicator/domain/{domain}"
        return self._check_endpoint(f"{self.BASE_URL}/domain/{domain}/general", link)


def compute_external_risk_score(
    abuse_score: int | None,
    vt_malicious: int | None,
    vt_suspicious: int | None,
    otx_pulses: int | None,
) -> int:
    """Compute a 0–100 external reputation risk score from available threat intel signals."""
    score = 0
    if abuse_score is not None:
        score = max(score, min(100, int(abuse_score)))
    if vt_malicious is not None or vt_suspicious is not None:
        mal = int(vt_malicious or 0)
        susp = int(vt_suspicious or 0)
        vt_pts = min(100, mal * 15 + susp * 6)
        score = max(score, vt_pts)
    if otx_pulses is not None and otx_pulses > 0:
        otx_pts = min(85, 25 + int(otx_pulses) * 10)
        score = max(score, otx_pts)
    return min(100, max(0, score))


def correlate_alert_with_intel(
    *,
    alert_category: str,
    local_severity: str,
    local_reason: str,
    intel_result: dict[str, Any] | None,
) -> dict[str, Any]:
    """
    Combine local behavioral evidence with external threat intelligence signals.

    Keeps local evidence and external intelligence strictly separate so analysts never
    treat an API score as definitive proof of compromise.
    """
    local_base = {"High": 65, "Medium": 45, "Low": 25}.get(local_severity, 40)
    if "Port" in alert_category:
        local_base = max(local_base, 50 if local_severity == "Medium" else local_base)
    if "outbound" in alert_category.lower():
        local_base = max(local_base, 55 if local_severity == "Medium" else local_base)

    ext_score = 0
    ext_parts: list[str] = []
    if intel_result and intel_result.get("status") == "ok":
        ext_score = int(intel_result.get("intel_risk_score", 0) or 0)
        if intel_result.get("abuse_score") is not None:
            ext_parts.append(f"AbuseIPDB: {intel_result['abuse_score']}%")
        if intel_result.get("vt_malicious") is not None:
            ext_parts.append(
                f"VirusTotal: {intel_result['vt_malicious']} malicious / {intel_result.get('vt_suspicious', 0)} suspicious"
            )
        if intel_result.get("otx_pulses") is not None:
            ext_parts.append(f"OTX: {intel_result['otx_pulses']} pulse(s)")
        if intel_result.get("country"):
            loc = ", ".join(p for p in (intel_result.get("city"), intel_result.get("country")) if p)
            ext_parts.append(f"Geo: {loc}")
    elif intel_result:
        ext_parts.append(intel_result.get("message") or intel_result.get("status", "Unavailable"))
    else:
        ext_parts.append("Not queried")

    # Weighted blend: local behavior leads (65%), external intel boosts priority (35%)
    combined = int(round(local_base * 0.65 + ext_score * 0.35))
    if local_severity == "High" and ext_score >= 50:
        combined = max(combined, 85)
    elif ext_score >= 75 and local_severity in ("High", "Medium"):
        combined = max(combined, 80)

    if combined >= 80:
        priority = "Critical"
    elif combined >= 60:
        priority = "High"
    elif combined >= 38:
        priority = "Medium"
    else:
        priority = "Low"

    return {
        "correlated_score": combined,
        "correlated_priority": priority,
        "local_evidence": f"[{local_severity}] {alert_category}: {local_reason}",
        "external_intelligence": " | ".join(ext_parts) if ext_parts else "No external intel",
        "disclaimer": (
            "External threat intelligence provides reputation context only and is not definitive proof of an attack."
        ),
    }


class ThreatIntelligenceService:
    """Orchestrates all 4 threat intelligence APIs with SQLite caching and rate limiting."""

    def __init__(
        self,
        config: DetectionConfig | None = None,
        db_path: Path = DEFAULT_DB_PATH,
        rate_limiter: RateLimiter | None = None,
        session: requests.Session | None = None,
    ) -> None:
        self.config = config or DetectionConfig()
        self.db_path = db_path
        self.rate_limiter = rate_limiter or RateLimiter(self.config.threat_intel_rate_limit_rpm)
        self.session = session

    def _is_cache_fresh(self, cached: dict[str, Any]) -> bool:
        ts_str = cached.get("last_checked")
        if not ts_str:
            return False
        try:
            checked_dt = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            return False
        ttl = timedelta(minutes=self.config.threat_intel_cache_ttl_minutes)
        return (_utc_now() - checked_dt) <= ttl

    def lookup(self, indicator: str, *, force_refresh: bool = False) -> dict[str, Any]:
        """Look up threat intelligence & geolocation for a public IP or domain."""
        classification = classify_indicator(indicator, internal_cidr=self.config.internal_cidr)
        if not classification["valid"]:
            return {
                "indicator": indicator.strip(),
                "indicator_type": "invalid",
                "status": "invalid_input",
                "message": classification["reason"],
                "from_cache": False,
                "providers": {},
                "intel_risk_score": 0,
                "last_checked": _utc_iso(),
            }

        normalized = classification["normalized"]
        kind = classification["kind"]

        if not classification["public"]:
            return {
                "indicator": normalized,
                "indicator_type": kind,
                "status": "skipped_private",
                "message": classification["reason"],
                "from_cache": False,
                "providers": {},
                "intel_risk_score": 0,
                "country": "",
                "city": "",
                "isp": "",
                "asn": "",
                "abuse_score": None,
                "vt_malicious": None,
                "vt_suspicious": None,
                "otx_pulses": None,
                "api_status": "Skipped (non-public IP)",
                "last_checked": _utc_iso(),
            }

        if not force_refresh:
            cached = get_threat_intel_cache(normalized, db_path=self.db_path)
            if cached and self._is_cache_fresh(cached):
                cached["from_cache"] = True
                return cached

        creds = get_api_credentials()
        timeout = self.config.threat_intel_timeout_seconds
        providers: dict[str, dict[str, Any]] = {}

        # 1. AbuseIPDB (IP only)
        if kind == "ip":
            if self.config.enable_abuseipdb and _env_bool("ENABLE_ABUSEIPDB", True):
                res = AbuseIPDBClient(
                    creds["abuseipdb"], timeout=timeout, rate_limiter=self.rate_limiter, session=self.session
                ).check_ip(normalized)
            else:
                res = ProviderResult("AbuseIPDB", "disabled", message="AbuseIPDB integration disabled.")
            providers["AbuseIPDB"] = res.to_dict()

        # 2. VirusTotal (IP or Domain)
        if self.config.enable_virustotal and _env_bool("ENABLE_VIRUSTOTAL", True):
            vt = VirusTotalClient(
                creds["virustotal"], timeout=timeout, rate_limiter=self.rate_limiter, session=self.session
            )
            res = vt.check_ip(normalized) if kind == "ip" else vt.check_domain(normalized)
        else:
            res = ProviderResult("VirusTotal", "disabled", message="VirusTotal integration disabled.")
        providers["VirusTotal"] = res.to_dict()

        # 3. IPinfo (IP only)
        if kind == "ip":
            if self.config.enable_ipinfo and _env_bool("ENABLE_IPINFO", True):
                res = IPinfoClient(
                    creds["ipinfo"], timeout=timeout, rate_limiter=self.rate_limiter, session=self.session
                ).check_ip(normalized)
            else:
                res = ProviderResult("IPinfo", "disabled", message="IPinfo integration disabled.")
            providers["IPinfo"] = res.to_dict()

        # 4. AlienVault OTX (IP or Domain)
        if self.config.enable_otx and _env_bool("ENABLE_ALIENVAULT_OTX", True):
            otx = AlienVaultOTXClient(
                creds["otx"], timeout=timeout, rate_limiter=self.rate_limiter, session=self.session
            )
            res = otx.check_ip(normalized) if kind == "ip" else otx.check_domain(normalized)
        else:
            res = ProviderResult("AlienVault OTX", "disabled", message="AlienVault OTX integration disabled.")
        providers["AlienVault OTX"] = res.to_dict()

        # Aggregate normalized fields
        abuse_data = providers.get("AbuseIPDB", {}).get("data", {})
        vt_data = providers.get("VirusTotal", {}).get("data", {})
        ipinfo_data = providers.get("IPinfo", {}).get("data", {})
        otx_data = providers.get("AlienVault OTX", {}).get("data", {})

        abuse_ok = providers.get("AbuseIPDB", {}).get("status") == "ok" and "abuse_confidence_score" in abuse_data
        vt_ok = providers.get("VirusTotal", {}).get("status") == "ok" and "malicious" in vt_data
        otx_ok = providers.get("AlienVault OTX", {}).get("status") == "ok" and "pulse_count" in otx_data

        abuse_score = abuse_data["abuse_confidence_score"] if abuse_ok else None
        vt_malicious = vt_data["malicious"] if vt_ok else None
        vt_suspicious = vt_data["suspicious"] if vt_ok else None
        otx_pulses = otx_data["pulse_count"] if otx_ok else None

        country = (
            ipinfo_data.get("country")
            or abuse_data.get("country_name")
            or vt_data.get("country")
            or otx_data.get("country_name")
            or ""
        )
        city = ipinfo_data.get("city") or ""
        region = ipinfo_data.get("region") or ""
        isp = ipinfo_data.get("isp") or abuse_data.get("isp") or vt_data.get("as_owner") or ""
        asn = ipinfo_data.get("asn") or vt_data.get("asn") or otx_data.get("asn") or ""

        any_ok = any(p.get("status") == "ok" for p in providers.values())
        status_summary = ", ".join(f"{name}: {info.get('status')}" for name, info in providers.items())
        risk_score = compute_external_risk_score(abuse_score, vt_malicious, vt_suspicious, otx_pulses)

        result = {
            "indicator": normalized,
            "indicator_type": kind,
            "status": "ok" if any_ok else "unavailable",
            "message": "Threat intelligence retrieved" if any_ok else "No external provider returned data",
            "from_cache": False,
            "providers": providers,
            "abuse_score": abuse_score,
            "abuse_reports": abuse_data.get("total_reports") if abuse_ok else None,
            "vt_malicious": vt_malicious,
            "vt_suspicious": vt_suspicious,
            "vt_harmless": vt_data.get("harmless") if vt_ok else None,
            "vt_undetected": vt_data.get("undetected") if vt_ok else None,
            "otx_pulses": otx_pulses,
            "otx_pulse_names": otx_data.get("pulse_names", []) if otx_ok else [],
            "country": country,
            "region": region,
            "city": city,
            "lat": ipinfo_data.get("lat"),
            "lon": ipinfo_data.get("lon"),
            "isp": isp,
            "asn": asn,
            "intel_risk_score": risk_score,
            "api_status": status_summary,
            "last_checked": _utc_iso(),
        }

        if any_ok:
            save_threat_intel_cache(result, db_path=self.db_path)

        return result

    def enrich_db_alerts(
        self,
        db_alerts: list[dict[str, Any]],
        *,
        force_refresh: bool = False,
    ) -> dict[str, Any]:
        """
        Enrich persisted SQLite alerts with external threat intelligence for public IPs.

        Deduplicates IP lookups across alerts and never leaks private/internal IPs.
        """
        checked_cache: dict[str, dict[str, Any]] = {}
        enriched_count = 0
        skipped_private = 0
        api_errors = 0

        for alert in db_alerts:
            # Choose external candidate IP (destination IP first if public, else source IP)
            candidates = [
                str(alert.get("dst_ip", "")).split(" ")[0],
                str(alert.get("src_ip", "")).split(" ")[0],
            ]
            chosen_public = None
            chosen_reason = "No public IP in alert"

            for cand in candidates:
                cls_info = classify_indicator(cand, internal_cidr=self.config.internal_cidr)
                if cls_info["valid"] and cls_info["public"]:
                    chosen_public = cls_info["normalized"]
                    break
                if cls_info["valid"]:
                    chosen_reason = cls_info["reason"]

            if not chosen_public:
                skipped_private += 1
                corr = correlate_alert_with_intel(
                    alert_category=alert.get("alert_category", ""),
                    local_severity=alert.get("severity", "Medium"),
                    local_reason=alert.get("detection_reason", ""),
                    intel_result={"status": "skipped_private", "message": chosen_reason},
                )
                update_alert_intelligence(
                    alert["alert_id"],
                    intel_indicator=candidates[0] if candidates[0] != "-" else candidates[1],
                    intel_summary=chosen_reason,
                    intel_risk_score=0,
                    priority_label=corr["correlated_priority"],
                    intel_checked_at=_utc_iso(),
                    db_path=self.db_path,
                )
                continue

            if chosen_public not in checked_cache:
                checked_cache[chosen_public] = self.lookup(chosen_public, force_refresh=force_refresh)

            intel = checked_cache[chosen_public]
            if intel["status"] != "ok":
                api_errors += 1

            corr = correlate_alert_with_intel(
                alert_category=alert.get("alert_category", ""),
                local_severity=alert.get("severity", "Medium"),
                local_reason=alert.get("detection_reason", ""),
                intel_result=intel,
            )
            update_alert_intelligence(
                alert["alert_id"],
                intel_indicator=chosen_public,
                intel_summary=corr["external_intelligence"],
                intel_risk_score=int(intel.get("intel_risk_score", 0) or 0),
                priority_label=corr["correlated_priority"],
                intel_checked_at=intel.get("last_checked") or _utc_iso(),
                db_path=self.db_path,
            )
            enriched_count += 1

        return {
            "unique_public_ips_checked": len(checked_cache),
            "alerts_enriched": enriched_count,
            "alerts_skipped_private": skipped_private,
            "provider_failures": api_errors,
            "results": checked_cache,
        }
