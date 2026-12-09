"""
config.py — Central configuration for the Raptor pipeline.

Values are read from environment variables (or a .env file at the project
root) and fall back to sensible defaults.  Edit .env to tune the pipeline
without touching source code.

Loading order:
  1. .env file (if present) — overrides OS env
  2. OS environment variables — override defaults
  3. Defaults in this file

Usage in every module:
    from config import cfg
    timeout = cfg.SCOUT_CONNECT_TIMEOUT
"""

import os
from pathlib import Path
from dataclasses import dataclass, field

# ── load .env ─────────────────────────────────────────────────────────────────
_ENV_FILE = Path(__file__).parent / ".env"

if _ENV_FILE.exists():
    for _line in _ENV_FILE.read_text(encoding="utf-8").splitlines():
        _line = _line.strip()
        if not _line or _line.startswith("#") or "=" not in _line:
            continue
        _k, _, _v = _line.partition("=")
        _k = _k.strip()
        _v = _v.strip().strip('"').strip("'")
        if _k and _k not in os.environ:        # OS env takes precedence
            os.environ[_k] = _v


def _env(key: str, default):
    """Read a typed env var; type is inferred from default."""
    raw = os.environ.get(key)
    if raw is None:
        return default
    try:
        if isinstance(default, bool):
            return raw.lower() in ("1", "true", "yes")
        if isinstance(default, int):
            return int(raw)
        if isinstance(default, float):
            return float(raw)
        if isinstance(default, tuple):
            return tuple(int(x) for x in raw.split(","))
        return raw
    except (ValueError, TypeError):
        return default


# ── config dataclass ──────────────────────────────────────────────────────────
@dataclass
class _Config:

    # ── Scout ─────────────────────────────────────────────────────────────────
    SCOUT_PORTS: tuple          = field(default_factory=lambda: _env("SCOUT_PORTS",         (554, 8554)))
    # Extra ports scanned only when SCOUT_EXTRA_PORTS is set in .env, e.g. "10554,50554,7070".
    # Disabled by default — adds ~2.5× probes per /16 when enabled.
    SCOUT_EXTRA_PORTS: tuple    = field(default_factory=lambda: _env("SCOUT_EXTRA_PORTS",    ()))
    SCOUT_CONNECT_TIMEOUT: float = field(default_factory=lambda: _env("SCOUT_CONNECT_TIMEOUT", 0.8))
    SCOUT_BANNER_TIMEOUT:  float = field(default_factory=lambda: _env("SCOUT_BANNER_TIMEOUT",  2.0))
    SCOUT_CONCURRENCY:     int   = field(default_factory=lambda: _env("SCOUT_CONCURRENCY",    2000))

    # ── Validate ──────────────────────────────────────────────────────────────
    VALIDATE_CONNECT_TIMEOUT: float = field(default_factory=lambda: _env("VALIDATE_CONNECT_TIMEOUT", 3.0))
    VALIDATE_READ_TIMEOUT:    float = field(default_factory=lambda: _env("VALIDATE_READ_TIMEOUT",    4.0))
    VALIDATE_WORKERS:         int   = field(default_factory=lambda: _env("VALIDATE_WORKERS",         50))

    # ── PathFuzz ──────────────────────────────────────────────────────────────
    PATHFUZZ_CONNECT_TIMEOUT: float = field(default_factory=lambda: _env("PATHFUZZ_CONNECT_TIMEOUT", 2.5))
    PATHFUZZ_READ_TIMEOUT:    float = field(default_factory=lambda: _env("PATHFUZZ_READ_TIMEOUT",    3.5))
    PATHFUZZ_WORKERS:         int   = field(default_factory=lambda: _env("PATHFUZZ_WORKERS",         20))

    # ── PassFuzz ──────────────────────────────────────────────────────────────
    PASSFUZZ_CONNECT_TIMEOUT: float = field(default_factory=lambda: _env("PASSFUZZ_CONNECT_TIMEOUT", 2.5))
    PASSFUZZ_REPLY_TIMEOUT:   float = field(default_factory=lambda: _env("PASSFUZZ_REPLY_TIMEOUT",   4.0))
    PASSFUZZ_MAX_REPLY_BYTES: int   = field(default_factory=lambda: _env("PASSFUZZ_MAX_REPLY_BYTES", 65536))
    PASSFUZZ_MAX_PATHS:       int   = field(default_factory=lambda: _env("PASSFUZZ_MAX_PATHS",       3))
    PASSFUZZ_BASELINE_USER:   str   = field(default_factory=lambda: _env("PASSFUZZ_BASELINE_USER",   "_raptor_probe_"))
    PASSFUZZ_BASELINE_PASS:   str   = field(default_factory=lambda: _env("PASSFUZZ_BASELINE_PASS",   "_not_a_real_password_"))
    PASSFUZZ_WORKERS:         int   = field(default_factory=lambda: _env("PASSFUZZ_WORKERS",         10))

    # ── Operator queues ───────────────────────────────────────────────────────
    Q_VALIDATE: int = field(default_factory=lambda: _env("Q_VALIDATE", 400))
    Q_PATHFUZZ: int = field(default_factory=lambda: _env("Q_PATHFUZZ", 200))
    Q_PASSFUZZ: int = field(default_factory=lambda: _env("Q_PASSFUZZ", 200))
    Q_INDEX:    int = field(default_factory=lambda: _env("Q_INDEX",    500))

    # ── Frame capture (ffmpeg) ────────────────────────────────────────────────
    FRAME_MAX_PARALLEL:      int   = field(default_factory=lambda: _env("FRAME_MAX_PARALLEL",       4))
    FRAME_FFMPEG_TIMEOUT_US: int   = field(default_factory=lambda: _env("FRAME_FFMPEG_TIMEOUT_US",  12000000)) # socket timeout µs
    FRAME_FFMPEG_ANALYZE_US: int   = field(default_factory=lambda: _env("FRAME_FFMPEG_ANALYZE_US",  15000000)) # analyzeduration µs
    FRAME_FFMPEG_PROBESIZE:  int   = field(default_factory=lambda: _env("FRAME_FFMPEG_PROBESIZE",   1024))     # KB (1 MB)
    FRAME_FFMPEG_SUBPROCESS_TIMEOUT: int = field(default_factory=lambda: _env("FRAME_FFMPEG_SUBPROCESS_TIMEOUT", 25))
    FRAME_SCALE:             str   = field(default_factory=lambda: _env("FRAME_SCALE",             "640:-1"))

    # ── Auto-tune ─────────────────────────────────────────────────────────────
    AUTOTUNE_INTERVAL: int = field(default_factory=lambda: _env("AUTOTUNE_INTERVAL", 30))
    AUTOTUNE_MIN:      int = field(default_factory=lambda: _env("AUTOTUNE_MIN",      300))
    AUTOTUNE_MAX:      int = field(default_factory=lambda: _env("AUTOTUNE_MAX",      5000))

    # ── Stats / UI ────────────────────────────────────────────────────────────
    STATS_INTERVAL: int = field(default_factory=lambda: _env("STATS_INTERVAL", 30))

    # ── Telegram notifications ────────────────────────────────────────────────
    BOT_TG_TK:  str = field(default_factory=lambda: _env("BOT_TG_TK",  ""))
    CHAT_TG_ID: str = field(default_factory=lambda: _env("CHAT_TG_ID", ""))

    # ── GeoIP (MaxMind GeoLite2) ──────────────────────────────────────────────
    GEOIP_MMDB_PATH:     str = field(default_factory=lambda: _env("GEOIP_MMDB_PATH",     "data/GeoLite2-City.mmdb"))
    GEOIP_ASN_MMDB_PATH: str = field(default_factory=lambda: _env("GEOIP_ASN_MMDB_PATH", "data/GeoLite2-ASN.mmdb"))


cfg = _Config()
