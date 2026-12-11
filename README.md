# PS-05 — Network Watch

A full-stack Network Monitoring, Flow Analytics, and Security Operations Center (SOC) triage application built with Python, Streamlit, Pandas, Plotly, SQLite, and Scapy.

---

## Key Features

- **Phase 1 — Network Traffic Analysis & Diagnostics (`flows.py`, `pages/traffic_analytics.py`)**
  - Parses workspace CSV exports (`data/flows.csv`, `data/sample_flows.csv`) and custom user-uploaded CSVs.
  - Supports flexible column aliases (`time`/`timestamp`, `src_ip`/`source_ip`, `dst_ip`/`destination_ip`, `port`/`dst_port`, `src_port`, `protocol`/`proto`, `bytes`/`octets`, `packets`, `duration`) and multiple timestamp formats (space-separated UTC, ISO-8601 `Z` / offsets, epoch seconds).
  - Explicitly accounts for **processed**, **valid**, **skipped**, **invalid**, and **duplicate** records — never silently discarding rows.

- **Phase 2 — Rolling-Window Suspicious Port Detection (`rules.py`, `pages/port_activity.py`)**
  - Sliding/rolling time-window detector catches both burst scans and slow, spread-out port scans across multiple 15-minute intervals (e.g., `10.42.11.68` scanning 13 ports at 19-minute intervals in `data/flows.csv`).
  - Distinguishes isolated benign uncommon ports from repeated or sensitive-port activity (`UNUSUAL_PORT`) and explains why each finding was flagged.

- **Phase 3 — Large & Repeated Outbound Data Detection (`rules.py`)**
  - Detects single large outbound transfers (`Large outbound flow`) and split/repeated large outbound transfers (`Repeated large outbound transfers`) with configurable MiB thresholds, severity scoring (`High`, `Medium`, `Low`), transfer rate context, and line-level evidence.

- **Phase 4 — SOC Web Dashboard (`app.py`, `pages/overview.py`)**
  - Dark-navy SOC theme with interactive Plotly visualizations: traffic timeline, incoming vs. outgoing traffic, top source/destination IPs, most frequently used ports, protocol distribution, suspicious port table, and large outbound transfer table.

- **Phase 5 — Persistent Alert Triage System (`database.py`, `pages/alerts.py`)**
  - Stores alerts and audit history in SQLite (`database/network_watch.db`).
  - Supports `Open`, `Investigating`, `Resolved`, and `False Positive` statuses, analyst investigation notes, filtering by severity/category/status/date, and IP/ID search.
  - Deterministic alert fingerprints prevent duplicate alerts when re-analyzing the same flows and preserve analyst triage state.

- **Phase 6 — Custom Detection Rules (`config.py`, `pages/settings.py`)**
  - Persistent UI configuration for large outbound thresholds, distinct port thresholds, rolling window duration, trusted IPs/ports, excluded devices, and scheduled backup exceptions (pre-seeded with the campus evening backup rule from `data/desk-notes.txt`).

- **Phase 7 — Historical Analytics (`pages/historical_analytics.py`)**
  - SQLite-backed daily, weekly, and monthly traffic trends, historical alert severity counts, resolved vs. unresolved breakdown, top suspicious source IPs, and frequently targeted ports.

- **Phase 8 — Optional Live Network Metadata Monitoring (`live_monitor.py`, `pages/live_monitoring.py`)**
  - Optional Scapy background packet metadata capture (IPs, ports, protocol, packet length only — **never** captures payloads, passwords, or message contents).
  - Gracefully handles missing Npcap drivers or non-Administrator permissions and never fabricates simulated traffic as live traffic.

- **Phase 9 — Multi-Format & Executive Period Reports (`report.py`, `executive_report.py`, `period_views.py`)**
  - Downloadable **HTML**, **CSV**, **Technical PDF**, and offline **Executive Summary PDF** (`Day`, `Week`, `Month`, or `All data`) with Matplotlib visual charts, plain-English explanations, status badge, comparisons, and glossary.
  - When PDFs are pre-generated in the same folder as the standalone HTML report (`watch.py`), relative links to those PDFs appear inside the HTML report's **Calendar (UTC)** section (omitted otherwise, as offline HTML cannot build PDFs on the fly).

- **Threat Intelligence Add-On (`threat_intelligence.py`, `pages/threat_intelligence.py`)**
  - Integrates **AbuseIPDB**, **VirusTotal**, **IPinfo**, and **AlienVault OTX** with SQLite caching, rate limiting, manual IP/domain lookup, and local-vs-external alert correlation.
  - Strictly skips private, loopback, reserved, documentation, and internal campus IPs (`10.42.0.0/16`) before making any external requests.

---

## Project Structure

```text
Synapse_5-main/
├── app.py                      # Streamlit SOC dashboard entrypoint
├── watch.py                    # Preserved CLI entrypoint (HTML/CSV/PDF + terminal summary)
├── flows.py                    # CSV/DataFrame ingestion, validation, deduplication
├── rules.py                    # Rolling-window port scan, unusual port & outbound detection
├── report.py                   # Console, HTML, CSV, and Technical PDF report generators
├── executive_report.py         # Offline Executive & Period (Day/Week/Month) PDF builder + Matplotlib charts
├── period_views.py             # Period resolution, UTC calendar grids, and period-scoped summaries
├── traffic_views.py            # Port-inferred service breakdowns, trends, talkers, and KPI deltas
├── report.css                  # SOC styling for standalone HTML reports
├── live_monitor.py             # Optional metadata-only Scapy packet capture
├── threat_intelligence.py      # AbuseIPDB, VirusTotal, IPinfo & AlienVault OTX clients + correlation
├── database.py                 # SQLite persistence for alerts, history, settings, trends, TI cache
├── config.py                   # DetectionConfig defaults & persistent storage
├── ui_theme.py                 # Shared Streamlit dark-navy theme & session helpers
├── .env.example                # Placeholder template for external API keys
├── .streamlit/config.toml      # Streamlit dark theme & navigation config
├── backend/                    # FastAPI + SQLAlchemy backend (organizations, flows, alerts, sources, statistics)
│   ├── models.py               # organizations/members, devices, network_flows, security_alerts, network_sources, historical_statistics
│   ├── generator.py            # Deterministic SYNTHETIC 90-day demo dataset (~120k flows)
│   ├── service.py              # Org isolation/RBAC, analytics, upload/export, health, test-connection
│   ├── api.py                  # REST endpoints (see Backend API section)
│   └── server.py               # uvicorn entrypoint (python -m backend.server)
├── pages/
│   ├── overview.py
│   ├── data_source.py          # Data Source Selection + organization setup/test-connection
│   ├── historical_traffic.py   # 90-day backend historical analytics dashboard
│   ├── traffic_analytics.py
│   ├── port_activity.py
│   ├── alerts.py
│   ├── threat_intelligence.py
│   ├── historical_analytics.py
│   ├── live_monitoring.py
│   └── settings.py
├── data/
│   ├── flows.csv               # 20,000-row campus firewall export
│   ├── sample_flows.csv        # Compact multi-day sample covering all alert types
│   └── desk-notes.txt          # Campus CIDR & scheduled evening backup reference
├── database/                   # Created automatically (network_watch.db, rules_config.json)
├── reports/                    # Created automatically for exported reports
└── tests/
    ├── test_flows.py
    ├── test_rules.py
    ├── test_database.py
    ├── test_reports_and_cli.py
    └── test_threat_intelligence.py
```

---

## Installation (Windows 11 / Python 3.10+)

1. **Create and activate a virtual environment (recommended):**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

2. **Install dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```

---

## Running the Application

### Launch the Streamlit SOC Dashboard
```powershell
streamlit run app.py
```
Then open the local URL shown in your terminal (typically `http://localhost:8501`).

### Interface, navigation & preferences
Dark theme by default with an optional **light theme** (sidebar toggle or Settings → Appearance; persisted per user along with display time zone, layout density, default date range, refresh interval and notification preferences). The sidebar groups the SOC workflow — Overview, Data Source, Historical (90d), Connect Data, Calendar, Traffic Analytics, Port Activity, Outbound Traffic, Threat Intelligence, Security Alerts, Alert Investigation, Historical Analytics, **Devices & Assets**, **Network Sources**, **Reports**, Detection Rules, Privacy, Settings — with a user-profile footer in hosted mode.

From the sidebar you also get: **global search** (IPs/devices/ports/protocols/alerts/sources), a **global time range** that initializes the Overview/Alerts filters, a **notifications popover** (critical alerts, connection failures, ingestion warnings — mark-as-read persisted per user), **quick actions** (critical alerts, report, add source, export alerts CSV, refresh), last-updated time and optional automatic refresh. Overview adds Inbound/Critical/Active-Sources/Data-Quality KPIs with prior-period deltas and sparklines, protocol distribution, top source/destination IPs and a Network Health panel. Alerts support protocol/direction filters, active-filter display + Clear Filters, acknowledge and analyst assignment; Alert Investigation shows first/last detected, related devices, recommended steps and a confirmation gate for closing alerts. *Devices & Assets* lists only real recorded fields (MAC/OS show “not available” when unknown). *Reports* builds HTML/Technical/Executive PDFs and filtered CSVs for a chosen period/severities.

### Frontend enhancements

- **Command palette** — the **⌘ Commands** button in the top bar/sidebar (also in Quick Actions) opens a filterable jump menu for every page plus actions (view critical/open alerts, refresh, toggle theme, privacy). Recently visited pages rank first. Browsers reserve Ctrl/Cmd+K and Streamlit widgets run sandboxed, so the palette is button-opened — see **Keyboard Shortcuts & Tips** for all tips.
- **Deep links** — append `?view=alerts` (also `overview`, `calendar`, `analytics`, `triage`, `historical`, `devices`, `sources`, `reports`, `settings`) to the URL to open a page directly; the footer shows the current page's slug. Programmatic navigation (search results, notifications) still takes precedence.
- **Bulk triage** (*Detected Alerts*) — select alerts on the current page and Acknowledge / Resolve / mark False Positive in one click (optional shared note; blank preserves existing notes), or assign them all to yourself. Each change is audit-logged per alert.
- **Saved views** (*Detected Alerts*) — name and persist the current filter set per workspace, then re-apply or delete it later. Stale values (e.g. a category from a previous dataset) fall back to *All* instead of breaking the filters.
- **Filtered CSV export** (*Detected Alerts*) — downloads every alert matching the current filters (respecting IP masking), not just the visible page.
- **SOC posture strip** (*Overview*) — a 0–100 posture score derived from open critical/high alerts, investigation load, and data-quality percentage, with reason chips and a clickable **Needs Attention** queue of the highest-severity open alerts.
- **Polish & accessibility** — sticky glass command bar with current-page breadcrumb, gradient primary buttons, large-text and reduce-motion preferences (Settings → Appearance), print stylesheet (Ctrl+P hides sidebar/controls), and a persistent footer. The onboarding banner's dismissal is now remembered per user.

### Data Source Selection (shown on open)
The dashboard opens with a **Data Source Selection** screen (also sidebar → *Data Source*):
- **Sample Data** — existing `data/flows.csv` with all analytics/alerts/reports (DEMO MODE chip).
- **Historical Demo (90 days)** — seeds the backend database with ~120,000 **SYNTHETIC DEMO DATA** flows (normal office, DNS/HTTP/HTTPS web, nightly backups, large outbound, unusual-port/repeated/suspicious simulated patterns — illustrative only, not actual incidents) and opens the dashboard plus *Historical (90d)* analytics (24h/7d/30d/90d/custom ranges, hourly/daily/weekly/monthly charts, protocol/category mix, top talkers, alert trends, CSV export).
- **Connect Organization** — organization setup (name + organization ID), source types NetFlow/IPFIX/sFlow/Syslog/live collector/CSV, **Test Connection**, saved status and incoming-traffic statistics. Only connect collectors you are authorized to use; only host/port are stored, never credentials.

Modes can be switched any time from *Data Source*; live captures in organization mode are mirrored into the backend (`source_type=live`) alongside historical records.

### Backend API & database setup (`backend/`)
FastAPI + SQLAlchemy. Default database is a local SQLite file (`database/backend.db` in the Streamlit workspace; tables auto-create). For PostgreSQL, set the connection string in the environment (never hardcode/commit credentials):

```powershell
pip install -r requirements.txt
$env:DATABASE_URL="postgresql+psycopg://user:password@localhost:5432/network_watch"
python -m backend.server          # http://127.0.0.1:8000  (NW_API_HOST/NW_API_PORT override)
```
```bash
DATABASE_URL=postgresql+psycopg://user:password@localhost:5432/network_watch python -m backend.server
```

Endpoints: `GET /api/health`, `GET /api/stats`, `POST|GET /api/organizations`, `POST|GET /api/data-sources`, `POST /api/data-sources/test`, `GET /api/flows`, `GET /api/flows/summary`, `GET /api/flows/historical`, `GET /api/analytics/daily|weekly|monthly`, `GET /api/analytics/top`, `GET /api/alerts`, `GET /api/alerts/trends`, `GET /api/devices`, `POST /api/flows/upload`, `GET /api/flows/export.csv`. Filters: `organization_id`, `start`, `end`, `preset` (24h/7d/30d/90d), `ip`, `protocol`, `category`, `source_type`, `severity`; flows/alerts/devices are paginated (`page`, `page_size`). Auth: optional `NW_API_TOKEN` (`X-API-Key` header) plus `X-User-Id` with per-organization roles (owner/admin/analyst/viewer) — cross-organization access returns 403 and all queries are parameter-bound. Seed the synthetic dataset programmatically if preferred:

```powershell
python -c "from backend.database import *; from backend import service; e=make_engine(sqlite_path=Path('database/backend.db')); init_backend_db(e); s=make_session_factory(e)(); o=service.ensure_demo_organization(s,'local'); print(service.ensure_demo_dataset(s,o.id,'local'))"
```

### Run the Classic CLI Tool (`watch.py`)
The original CLI workflow continues to work and now uses the upgraded parser, rolling-window detector, and persistent rules:
```powershell
python watch.py
```
Additional CLI options:
```powershell
python watch.py data/sample_flows.csv --output out/sample.html --csv-report reports/alerts.csv --pdf-report reports/summary.pdf
python watch.py data/flows.csv --executive-pdf out/executive.pdf --output out/network.html
python watch.py data/demo/flows_100days.csv --executive-pdf reports/nov.pdf --period month:2026-11
python watch.py --period-from-db --executive-pdf reports/day.pdf --period day:2026-11-12
python watch.py --batch-pdf month:2026-11 --out-dir reports/
python watch.py --kind "Port activity" --host 10.42.11.68
```

---

## Running Tests

```powershell
pytest -v
```

---

## Live Monitoring Requirements & Limitations

- **Windows 11 Requirements:** Real-time packet capture via `scapy` requires **Npcap** (installed with *WinPcap API-compatible Mode*) and launching the terminal/Streamlit process **as Administrator** (`Run as Administrator`).
- **Linux / macOS Requirements:** Requires `root` (`sudo`) or `CAP_NET_RAW` capability on the Python binary.
- **Privacy Guarantee:** `live_monitor.py` inspects L3/L4 header metadata only (`timestamp`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, `bytes`) and never reads or stores packet payloads.
- **Graceful Fallback:** If Npcap or Administrator privileges are unavailable, the Live Monitoring page clearly explains the system requirement while all CSV analysis, alert triage, historical analytics, and report generation features remain 100% functional.
- **Sample Data Note:** `data/flows.csv` and `data/sample_flows.csv` contain simulated campus traffic (RFC 5737 documentation IPs and `10.42.0.0/16` internal hosts) for offline testing and demonstration.

---

## External Threat Intelligence API Setup (Optional)

Network Watch works completely offline without any API keys. When API keys are configured, public routable IPs can be enriched and correlated with local alerts.

### 1. Obtaining API Keys
- **AbuseIPDB:** Register at [https://www.abuseipdb.com/](https://www.abuseipdb.com/) and create an API v2 key in **Account → API** (`ABUSEIPDB_API_KEY`).
- **VirusTotal:** Register at [https://www.virustotal.com/](https://www.virustotal.com/) and copy your API key from your profile **API Key** page (`VIRUSTOTAL_API_KEY`).
- **IPinfo:** Register at [https://ipinfo.io/](https://ipinfo.io/) and copy your access token from the dashboard (`IPINFO_TOKEN`).
- **AlienVault OTX:** Register at [https://otx.alienvault.com/](https://otx.alienvault.com/) and copy your OTX key under **Settings** (`ALIENVAULT_OTX_API_KEY`).

### 2. Configuring `.env`
Copy `.env.example` to `.env` in the project root (`.env` is gitignored and never committed):
```powershell
Copy-Item .env.example .env
```
Fill in any subset of keys you want to use:
```ini
ABUSEIPDB_API_KEY=your_abuseipdb_key
VIRUSTOTAL_API_KEY=your_virustotal_key
IPINFO_TOKEN=your_ipinfo_token
ALIENVAULT_OTX_API_KEY=your_otx_key
```

### 3. How Each Integration Works & Rate Limits
- **AbuseIPDB (`v2/check`):** Retrieves abuse confidence score (`0–100`), total reports, country, ISP, and usage type for public IPs. Free tier is typically limited to ~1,000 checks/day.
- **VirusTotal (`v3/ip_addresses` & `v3/domains`):** Retrieves engine detection counts (`malicious`, `suspicious`, `harmless`, `undetected`), ASN/owner, and links to the VirusTotal web investigation page. Public free API keys are rate-limited (typically 4 requests/min and 500/day).
- **IPinfo (`/{ip}/json`):** Retrieves country, region, city, approximate latitude/longitude, ISP, and ASN for external connections. Free tier supports up to 50,000 requests/month.
- **AlienVault OTX (`/api/v1/indicators`):** Searches threat intelligence pulses, tags, and country/ASN metadata for public IPs and domains.
- **Caching & Privacy Protections:**
  - Results are cached in SQLite (`threat_intel_cache`) for the configured TTL (default `360` minutes) to avoid redundant queries.
  - HTTP `429` responses automatically trigger a per-provider cooldown window, and a sliding-window rate limiter caps requests per minute.
  - Private, loopback, reserved, RFC 5737 documentation (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), and internal campus (`10.42.0.0/16`) IPs are **never** queried externally.
  - External API scores are shown separately from local behavioral evidence and never auto-block traffic.

### 4. Enabling or Disabling Individual Integrations
- **Via UI:** Open **Detection Rules** in the Streamlit sidebar and toggle **Auto-enrich public alert IPs** or individual checkboxes for **AbuseIPDB**, **VirusTotal**, **IPinfo**, and **AlienVault OTX**, then click **Save Rules & Re-Scan Active Flows**.
- **Via `.env`:** Set `ENABLE_ABUSEIPDB=false`, `ENABLE_VIRUSTOTAL=false`, `ENABLE_IPINFO=false`, or `ENABLE_ALIENVAULT_OTX=false`.
- **Consent first:** external lookups are **off by default for uploaded data**. Enable them only from the **Privacy** page, which shows exactly what is sent (public IPs only, never private/internal addresses). In hosted mode, API keys come only from the server secret store — users never see or type them.

---

## Multi-user & hosted mode (`HOSTED_MODE`)

Local mode (default, `HOSTED_MODE=false`) keeps today's single-user experience: no login, one local workspace. Hosted mode is for public/multi-visitor deployments:

```powershell
$env:HOSTED_MODE="true"; streamlit run app.py   # PowerShell
HOSTED_MODE=true streamlit run app.py          # bash/Linux
```

In hosted mode: **login is required** on every page (email + password, scrypt-hashed, lockout after 5 failed attempts, 30-minute idle session timeout), **live monitoring is disabled**, upload limits are stricter (50 MB / 500k rows), and each account gets an isolated workspace under `database/users/<random-hex-id>/` (own database, rules config, uploads, reports, mapping profile, threat-intel cache and audit log). Optional Streamlit OIDC (`st.login`) is also supported when the host configures it in secrets; email + password always works.

**Connect Your Data wizard** (sidebar → *Connect Data*, also the landing-page buttons "Try with demo data" / "Upload my data"): upload `.csv`, `.tsv`, `.csv.gz`, `.zip` or `.xlsx` (first sheet, when openpyxl is installed), auto-detect/map columns, choose time zone, day/month order and duration unit, preview 20 rows, answer network questions (internal CIDR, scheduled backup, trusted IPs/ports), review a validation report (rows in file = valid + invalid + duplicate; invalid rows downloadable), then analyze. Re-uploading the same file never double-counts, and a per-user mapping profile can skip steps next time.

**Privacy page** (sidebar → *Privacy*): plain-English notice, IP masking (off / last-part / salted hash) for screens and all reports, external-lookup consent, **Export my data** (ZIP), **Delete my data** (type `DELETE`; also deletes the hosted login account), and the retention period (hosted default 30 days; demo workspaces expire after 1 hour). The notice text is a template — see the review note in `pages/privacy.py` and `SECURITY.md`. **Do not upload data you are not allowed to share.**

**Forgot password:** we do not send reset emails. A server administrator resets it manually:

```powershell
python -c "from auth import reset_password; reset_password('user@example.com', 'new-password-10')"
```

**Scheduled/local import & cleanup (no web server needed):**

```powershell
python ingest_folder.py --watch-dir C:\flow-drops --user <user_id>   # processes new files, moves them to processed/
python cleanup.py --days 30                                          # retention cleanup (--dry-run supported)
```

### Hosting safely (checklist)

1. Serve **HTTPS only** via the host or a reverse proxy — the app has no built-in TLS.
2. Set `HOSTED_MODE=true` and put API keys in the host's **secret store** (never commit `.env`; it is git-ignored — placeholder secrets make hosted mode refuse to start).
3. Put the app behind the host's firewall rules; keep XSRF protection on (`.streamlit/config.toml`).
4. Store `database/` on an **encrypted persistent disk**; back it up under the same retention rules.
5. Live monitoring is automatically disabled in hosted mode.
6. Before launch, **test with two different accounts**: upload as A, confirm B sees no alerts/history/reports/settings of A; try demo mode unauthenticated; confirm logout blocks all data pages.
7. Streamlit Community Cloud may not provide persistent disk — use demo mode there or an external storage plan (hosted workspaces would not survive restarts).

See `SECURITY.md` for storage, protections and known limitations. Dependencies: keep them updated and run `pip check` (currently: no broken requirements).

> **Future work:** token-based upload API for programmatic ingestion (per-user tokens, rate limits, server-side auth). Not built in this release — folder import (`ingest_folder.py`) covers the local scheduled case.
