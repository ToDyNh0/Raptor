"""
workers/asn_filter.py — ASN-based block pre-filter.

Loads GeoLite2-ASN.mmdb once and checks whether a /16 block belongs to a
known datacenter, cloud, CDN or transit ASN.  Skip-patterns live in
data/asn_skip.txt (case-insensitive substrings of ASN org name).

Usage:
    from workers.asn_filter import should_skip_block

    skip, reason = should_skip_block(92, 124)
    # skip=False, reason=""

    skip, reason = should_skip_block(8, 8)
    # skip=True, reason="ASN15169 (Google LLC)"
"""

from __future__ import annotations

from pathlib import Path

try:
    import geoip2.database  # type: ignore
    _HAS_GEOIP2 = True
except ImportError:
    _HAS_GEOIP2 = False

from config import cfg

# ── lazy singletons ───────────────────────────────────────────────────────────
_reader:   "geoip2.database.Reader | None" = None
_patterns: list[str] = []
_loaded:   bool = False


def _load() -> None:
    global _reader, _patterns, _loaded
    if _loaded:
        return
    _loaded = True

    if not _HAS_GEOIP2:
        return

    asn_path = Path(cfg.GEOIP_ASN_MMDB_PATH)
    if not asn_path.exists():
        return

    try:
        _reader = geoip2.database.Reader(str(asn_path))
    except Exception:
        return

    skip_file = Path("data/asn_skip.txt")
    if not skip_file.exists():
        return

    for raw in skip_file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            _patterns.append(line.lower())


def should_skip_block(a: int, b: int) -> tuple[bool, str]:
    """
    Return (True, reason) if the /16 block `a.b.0.0/16` belongs to a
    datacenter / cloud / CDN / transit ASN and should be skipped.
    Return (False, "") otherwise or when the mmdb is unavailable.

    Uses `a.b.0.1` as the representative IP for the lookup.
    """
    _load()
    if _reader is None or not _patterns:
        return False, ""

    ip = f"{a}.{b}.0.1"
    try:
        rec  = _reader.asn(ip)
        org  = (rec.autonomous_system_organization or "").lower()
        asn  = rec.autonomous_system_number
        name = rec.autonomous_system_organization or "unknown"
        for pat in _patterns:
            if pat in org:
                return True, f"ASN{asn} ({name})"
    except Exception:
        pass

    return False, ""


def asn_info(ip: str) -> str:
    """Return 'ASNxxxxx (Org Name)' for a given IP, or '' on failure."""
    _load()
    if _reader is None:
        return ""
    try:
        rec = _reader.asn(ip)
        return f"ASN{rec.autonomous_system_number} ({rec.autonomous_system_organization})"
    except Exception:
        return ""
