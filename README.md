# Raptor

Async RTSP scanner for large-scale statistical analysis of misconfigured IP cameras. Built for academic research on default credential exposure across the public internet.

> **Research context:** This tool tests only factory-default credentials (e.g. `admin:admin`, `admin:12345`) for the purpose of measuring misconfiguration rates across camera vendors. It is not designed or intended for unauthorized access.

---

## Pipeline

```
SCOUT ──► VALIDATE ──► 200 ──────────────────────────► INDEX
                   └──► 401 ──► PASSFUZZ ──► cracked ──► INDEX
                   └──► 404 ──► PATHFUZZ ──► 200 ──────► INDEX
                                         └──► 401 ──► PASSFUZZ
```

Each stage runs as an async worker pool. The operator coordinates all queues and persists state so scans resume after restart.

---

## Features

- **ASN pre-filter** — skips datacenter, CDN and backbone ranges before probing (via GeoLite2-ASN)
- **Brand detection** — identifies Hikvision, Dahua, Reolink, Axis, Samsung/Hanwha, TP-Link, XMEye, Foscam and others from server headers and realm strings
- **Brand-ordered path fuzzing** — tests vendor-specific RTSP paths first, reducing probes per camera
- **Lockout-aware credential fuzzing** — respects per-brand lockout limits (Hikvision IP-lock, Axis/TP-Link session-lock) with TCP reconnect between groups
- **Silent DVR detection** — detects cameras that accept TCP but don't respond to OPTIONS
- **Autotune** — adjusts scout concurrency based on observed throughput and CPU
- **Telegram notifications** — per-conquest alerts with brand, geolocation and ASN; per-block summaries
- **Frame capture** — grabs one JPEG frame via ffmpeg for each conquered stream
- **Full resume** — `data/scout/state.json` tracks completed /16 blocks; restarts from where the previous run ended

---

## Requirements

- Python 3.11+
- `geoip2` — ASN and city lookups
- `requests` — Telegram API
- `ffmpeg` in PATH (optional, for frame capture)
- MaxMind GeoLite2 databases (`GeoLite2-ASN.mmdb`, `GeoLite2-City.mmdb`) in `data/`

```bash
pip install geoip2 requests
```

---

## Setup

**1. Clone**
```bash
git clone https://github.com/ToDyNh0/Raptor.git
cd Raptor
```

**2. Databases**

Download from [maxmind.com](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data) (free account required):
- `GeoLite2-ASN.mmdb` → `data/`
- `GeoLite2-City.mmdb` → `data/`

**3. Credentials wordlist**

Create `creds.txt` — one `user:pass` pair per line:
```
admin:
admin:admin
admin:12345
admin:123456
admin:888888
```

**4. RTSP path wordlist**

Create `paths.txt` — one path per line:
```
/
/live/main
/stream1
/Streaming/Channels/101
/cam/realmonitor?channel=1&subtype=0
```

**5. Environment**

Copy and edit `.env`:
```bash
# Telegram (optional)
BOT_TG_TK=your_bot_token
CHAT_TG_ID=your_chat_id

# Scanner tuning (optional — defaults shown)
SCOUT_PORTS=554,8554
SCOUT_CONCURRENCY=2000
SCOUT_CONNECT_TIMEOUT=0.8
VALIDATE_WORKERS=50
PATHFUZZ_WORKERS=20
PASSFUZZ_WORKERS=10

# Extra ports (disabled by default — adds ~2.5× scan time)
# SCOUT_EXTRA_PORTS=10554,50554,7070
```

---

## Usage

```bash
# Full pipeline
python raptor_operator.py

# Disable credential fuzzing
python raptor_operator.py --no-passfuzz

# Disable path fuzzing
python raptor_operator.py --no-pathfuzz

# Stop gracefully
Ctrl+C
```

---

## Output

| Path | Contents |
|---|---|
| `data/scout/hits.jsonl` | Raw RTSP hits from scout |
| `data/validate/results.jsonl` | Validate results per hit |
| `data/pathfuzz/results.jsonl` | Path fuzz results |
| `data/passfuzz/results.jsonl` | Credential fuzz results |
| `data/index/conquered.json` | All confirmed cameras |
| `data/index/frames/` | JPEG frames (one per camera) |
| `data/raptor.log` | Full log |

---

## Workers

| File | Role |
|---|---|
| `workers/scout.py` | TCP probe + banner grab across /16 blocks |
| `workers/validate.py` | RTSP DESCRIBE to confirm hit and get status |
| `workers/pathfuzz.py` | Tests RTSP sub-paths to find valid stream |
| `workers/passfuzz.py` | Tests credential pairs with lockout awareness |
| `workers/brand.py` | Brand detection, path tables, lockout config |
| `workers/asn_filter.py` | ASN lookup to skip datacenter ranges |
| `workers/notifier.py` | Telegram notifications |
| `workers/logger.py` | Structured logging to file and console |
| `config.py` | Centralized config from `.env` |
| `raptor_operator.py` | Async orchestrator — queues, workers, autotune |

---

## ASN Filter

The file `data/asn_skip.txt` contains org-name patterns used to skip entire /16 blocks before scanning. Add any pattern (case-insensitive substring match against the ASN org name) to skip that block entirely:

```
amazon
google
microsoft
cloudflare
akamai
```

Skipped blocks are still saved to `state.json` so they are not re-evaluated on restart.

---

## Disclaimer

This tool is provided for **academic and security research purposes only**. The authors are not responsible for misuse. Only run against networks you are authorized to test, or in a research context studying publicly exposed default configurations.
