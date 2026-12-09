"""
workers/brand.py — Shared brand detection and brand-aware lookup tables.

Used by scout, validate, pathfuzz, passfuzz, notifier, and operator so that
brand intelligence is defined once and flows through the entire pipeline.
"""

from __future__ import annotations
import re

_HEX24 = re.compile(r'^[0-9a-f]{24}$')
_HEX32 = re.compile(r'^[0-9a-f]{32}$')


# ── Brand detection ───────────────────────────────────────────────────────────

def detect_brand(
    server: str = "",
    url:    str = "",
    realm:  str = "",
    user:   str = "",
    pwd:    str = "",
) -> str:
    """
    Infer camera brand from any combination of server header, stream URL,
    RTSP realm, and credential pair.  Returns a brand name string or '—'.
    Priority: server header > path pattern > realm pattern > credential sig.
    """
    s = server.lower()
    r = realm.lower()

    # Server header (most reliable)
    if "hikvision"           in s: return "Hikvision"
    if "dahua"               in s: return "Dahua"
    if "axis"                in s: return "Axis"
    if "reolink"             in s: return "Reolink"
    if "samsung"             in s or "hanwha" in s: return "Samsung/Hanwha"
    if "vivotek"             in s: return "Vivotek"
    if "uniview"             in s or "uniview" in s: return "Uniview"
    if "foscam"              in s: return "Foscam"
    if "mobotix"             in s: return "Mobotix"
    if "bosch"               in s: return "Bosch"
    if "sony"                in s: return "Sony"
    if "panasonic"           in s: return "Panasonic"
    if "h264dvr"             in s: return "H264DVR"
    if "topsvision"          in s: return "Topsvision"
    if "qualvision"          in s: return "Qualvision"
    if "rtprtspflyer"        in s: return "XMEye"
    if "tp-link"             in s or "tplink" in s: return "TP-Link"

    # Stream path pattern
    if "/Streaming/Channels/" in url or "/ISAPI/" in url: return "Hikvision"
    if "cam/realmonitor"       in url:                     return "Dahua"
    if "h264Preview_"          in url or "h265Preview_" in url: return "Reolink"
    if "axis-media"            in url:                     return "Axis"
    if "media.smp"             in url:                     return "Samsung/Hanwha"
    if "live.sdp"              in url:                     return "Vivotek"
    if "unicast/c"             in url:                     return "Uniview"

    # Realm pattern
    if _HEX24.match(r) or _HEX32.match(r): return "Hikvision"
    if "dahuartsp"  in r:                   return "Dahua"
    if "tp-link"    in r:                   return "TP-Link"
    if "ip camera"  in r:                   return "H264DVR"
    if "login to"   in r:                   return "XMEye"

    # Credential signature
    if user == "default"  and pwd == "tluafed":  return "Dahua"
    if user == "888888":                          return "Hikvision"
    if user == "666666":                          return "Hikvision"
    if user == "tapoadmin":                       return "TP-Link"
    if user == "ubnt":                            return "Ubiquiti"
    if pwd  == "4321"     and user == "admin":    return "Samsung/Hanwha"
    if pwd  == "axis"     and user == "root":     return "Axis"
    if pwd  == "tluafed":                         return "Dahua"
    if pwd  in ("hikadmin", "hik12345"):          return "Hikvision"
    if pwd  == "xmadmin":                         return "XMEye"
    if pwd  in ("foscam", "ipcam", "amcrest"):    return "Foscam"

    return "—"


# ── Brand-specific RTSP paths (ordered by likelihood) ─────────────────────────

BRAND_PATHS: dict[str, list[str]] = {
    "Hikvision": [
        "/Streaming/Channels/101", "/Streaming/Channels/102",
        "/Streaming/Channels/201", "/Streaming/Channels/202",
        "/Streaming/Channels/301", "/Streaming/Channels/401",
        "/Streaming/Channels/501", "/Streaming/Channels/601",
        "/Streaming/Channels/1",   "/Streaming/Channels/2",
        "/ISAPI/Streaming/channels/101", "/ISAPI/Streaming/channels/201",
        "/h264/ch01/main/av_stream", "/h264/ch01/sub/av_stream",
        "/h264/ch02/main/av_stream",
    ],
    "Dahua": [
        "/cam/realmonitor?channel=1&subtype=0",
        "/cam/realmonitor?channel=1&subtype=1",
        "/cam/realmonitor?channel=2&subtype=0",
        "/cam/realmonitor?channel=3&subtype=0",
        "/cam/realmonitor?channel=4&subtype=0",
        "/cam/realmonitor?channel=1&subtype=0&unicast=true&proto=Onvif",
        "/live", "/live/main",
    ],
    "Reolink": [
        "/h264Preview_01_main", "/h265Preview_01_main",
        "/h264Preview_01_sub",  "/h264Preview_02_main",
        "/h264Preview_03_main", "/h264Preview_04_main",
        "/0",
    ],
    "TP-Link": [
        "/stream1", "/stream2", "/video1", "/video2",
        "/live/ch00_0", "/0",
    ],
    "Axis": [
        "/axis-media/media.amp",
        "/axis-media/media.amp?videocodec=h264",
        "/mpeg4/media.amp",
        "/mjpg/video.mjpg",
    ],
    "Samsung/Hanwha": [
        "/profile1/media.smp", "/profile2/media.smp",
        "/LiveChannel/0/media.smp",
        "/live/profile1", "/live",
    ],
    "Vivotek": [
        "/live.sdp", "/live2.sdp",
    ],
    "Uniview": [
        "/media/video1", "/media/video2",
        "/unicast/c1/s0/live", "/unicast/c1/s1/live",
    ],
    "XMEye": [
        "/ch00/0", "/ch01/0", "/ch02/0",
        "/0", "/1",
    ],
    "H264DVR": [
        "/0", "/1", "/ch00/0", "/ch01/0",
        "/user=admin&password=&channel=1&stream=0.sdp",
        "/live", "/live/main",
    ],
    "Foscam": [
        "/videoMain", "/videoSub", "/videoMobile", "/video.cgi",
        "/0",
    ],
    "Bosch": [
        "/rtsp_tunnel", "/live.sdp", "/0",
    ],
}


def paths_for_brand(brand: str, full_list: list[str]) -> list[str]:
    """
    Return an ordered path list: brand-specific first, then remaining paths
    from full_list that were not already in the brand list.
    If brand is unknown ('—'), returns full_list unchanged.
    """
    specific = BRAND_PATHS.get(brand, [])
    if not specific:
        return full_list
    seen = set(specific)
    rest = [p for p in full_list if p not in seen]
    return specific + rest


# ── Lockout behaviour by brand ────────────────────────────────────────────────
# (max_creds, ip_locked)
#   max_creds  : maximum safe credential attempts before lockout triggers
#   ip_locked  : True  = camera locks by IP (reconnect does NOT help)
#                False = camera locks by session (reconnect resets the counter)

LOCKOUT_BRANDS: dict[str, tuple[int, bool]] = {
    "Hikvision":      (5,  True),   # IP-locked 30 min after ~5 failures
    "Axis":           (10, False),  # session-locked; reconnect resets counter
    "TP-Link":        (3,  False),  # session-locked; closes conn after 3 failures
    "Samsung/Hanwha": (5,  False),  # session-locked
}


# ── Brand-specific credential priority lists ───────────────────────────────────
# Small, high-probability lists used when lockout brand is detected.
# Tried BEFORE the full generic wordlist, and exclusively for IP-locked brands.

BRAND_CREDS: dict[str, list[tuple[str, str]]] = {
    "Hikvision": [
        ("admin",   ""),
        ("admin",   "admin"),
        ("admin",   "12345"),
        ("admin",   "hikadmin"),
        ("888888",  "888888"),
        ("666666",  "666666"),
    ],
    "Dahua": [
        ("admin",   "admin"),
        ("admin",   ""),
        ("admin",   "12345"),
        ("default", "tluafed"),
        ("admin",   "dahua"),
        ("admin",   "1234567"),
    ],
    "Axis": [
        ("root",  ""),
        ("root",  "pass"),
        ("root",  "axis"),
        ("admin", "admin"),
        ("admin", ""),
    ],
    "TP-Link": [
        ("admin",     "admin"),
        ("admin",     ""),
        ("tapoadmin", "tapoadmin"),
        ("admin",     "tplink"),
    ],
    "Samsung/Hanwha": [
        ("admin", "4321"),
        ("admin", "admin"),
        ("admin", ""),
        ("admin", "samsung"),
        ("admin", "1234"),
    ],
    "Reolink": [
        ("admin", ""),
        ("admin", "admin"),
        ("admin", "reolink"),
        ("admin", "Reolink123"),
    ],
    "XMEye": [
        ("admin",  ""),
        ("admin",  "admin"),
        ("admin",  "xmadmin"),
        ("888888", "888888"),
    ],
    "H264DVR": [
        ("admin", ""),
        ("admin", "admin"),
        ("admin", "12345"),
        ("admin", "1234"),
    ],
    "Foscam": [
        ("admin", ""),
        ("admin", "admin"),
        ("admin", "foscam"),
        ("admin", "ipcam"),
    ],
}
