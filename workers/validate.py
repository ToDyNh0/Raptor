"""
workers/validate.py — RTSP validation worker.
Receives a hit from scout, sends DESCRIBE (skipping the redundant OPTIONS
round-trip), classifies as 200 / 401 / 404 / 400 / down, and reports back
for routing.

Changes from v1:
  - OPTIONS round-trip removed (saves 1 RTT per camera)
  - 400 routed to pathfuzz instead of discarded
  - Brand-aware fallback path ordering (uses brand_hint from scout hit)
  - Silent-DVR hits (hit["silent"]=True) handled without prior OPTIONS
"""

import asyncio
from datetime import datetime, timezone

from config import cfg
from workers.logger import log
from workers.brand  import BRAND_PATHS, paths_for_brand

CONNECT_TIMEOUT = cfg.VALIDATE_CONNECT_TIMEOUT
READ_TIMEOUT    = cfg.VALIDATE_READ_TIMEOUT

# Generic fallback paths tried when DESCRIBE / returns 404 or 400.
# Brand-specific paths are prepended automatically via paths_for_brand().
_GENERIC_FALLBACKS = [
    "/live", "/live/main",
    "/stream", "/stream1",
    "/ch0", "/ch01",
    "/video", "/videoMain",
    "/cam/realmonitor?channel=1&subtype=0",
    "/Streaming/Channels/101",
    "/Streaming/Channels/201",
    "/Streaming/Channels/1",
    "/h264/ch01/main/av_stream",
    "/h264Preview_01_main",
    "/onvif1", "/0", "/1",
]

W = "VALIDATE"

_VIDEO_CODECS = ("H264", "H265", "H26", "MPEG4", "MP4V", "JPEG", "MJPEG", "HEVC", "AVC")


def _parse_sdp(body: str) -> dict:
    """Return structured SDP media info from a DESCRIBE response body."""
    has_video = "m=video" in body and (
        "a=rtpmap" in body or any(c in body for c in _VIDEO_CODECS)
    )
    has_audio = "m=audio" in body
    has_meta  = "m=application" in body
    parts     = (["video"] if has_video else []) + (["audio"] if has_audio else []) + (["meta"] if has_meta else [])
    return {
        "has_video":  has_video,
        "has_audio":  has_audio,
        "has_meta":   has_meta,
        "media_type": "+".join(parts) if parts else ("sdp" if "v=0" in body else ""),
        "valid":      has_video or has_audio,
    }


def _parse_reply(raw: bytes) -> tuple[str | None, dict, str]:
    text  = raw.decode("utf-8", errors="replace")
    lines = text.split("\r\n")
    code  = None
    if lines and lines[0].startswith("RTSP/"):
        parts = lines[0].split(None, 2)
        if len(parts) >= 2:
            code = parts[1]
    hdrs: dict[str, str] = {}
    body_i = 0
    for i, ln in enumerate(lines[1:], 1):
        if not ln:
            body_i = i + 1
            break
        if ":" in ln:
            k, v = ln.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    return code, hdrs, "\r\n".join(lines[body_i:])


async def validate_host(ip: str, port: int, brand_hint: str = "—") -> dict:
    """
    DESCRIBE on a single TCP connection (OPTIONS removed).
    If DESCRIBE / returns 404 or 400, tries brand-ordered fallback paths on
    the same connection before giving up.

    Returns a result dict with keys:
      status       : '200' | '401' | '404' | '400' | 'down'
      path         : the DESCRIBE path that produced the status
      realm        : extracted from WWW-Authenticate (or None)
      server       : Server header (or None)
      sdp          : bool — SDP body was present
      describe_code: raw DESCRIBE response code
      brand_hint   : passed through for downstream routing
    """
    log(W, "INFO", f"Probing {ip}:{port}  brand={brand_hint}")

    try:
        r, w = await asyncio.wait_for(
            asyncio.open_connection(ip, port), timeout=CONNECT_TIMEOUT
        )
    except (asyncio.TimeoutError, ConnectionRefusedError, OSError) as exc:
        code = "TIMEOUT" if isinstance(exc, asyncio.TimeoutError) else "REFUSED"
        log(W, "DOWN", f"{ip}:{port}  connect={code}")
        return _result(ip, port, "down", None, None, None, None, "", brand_hint)

    desc_code = None
    desc_hdr: dict = {}
    body      = ""
    desc_path = "/"
    cseq      = 1

    try:
        # DESCRIBE / — no OPTIONS round-trip
        w.write((f"DESCRIBE rtsp://{ip}:{port}/ RTSP/1.0\r\n"
                 f"CSeq: {cseq}\r\nUser-Agent: RaptorValidate/2.0\r\n"
                 f"Accept: application/sdp\r\n\r\n").encode())
        await asyncio.wait_for(w.drain(), 1.0)
        raw = await asyncio.wait_for(r.read(8192), READ_TIMEOUT)
        desc_code, desc_hdr, body = _parse_reply(raw)
        cseq += 1

        # On 404 or 400 try brand-ordered fallback paths (same connection)
        if desc_code in ("404", "400"):
            log(W, "DEBUG", f"{ip}:{port}  / → {desc_code}, trying fallbacks")
            fallbacks = paths_for_brand(brand_hint, _GENERIC_FALLBACKS)
            for path in fallbacks:
                w.write((f"DESCRIBE rtsp://{ip}:{port}{path} RTSP/1.0\r\n"
                         f"CSeq: {cseq}\r\nUser-Agent: RaptorValidate/2.0\r\n"
                         f"Accept: application/sdp\r\n\r\n").encode())
                await asyncio.wait_for(w.drain(), 1.0)
                raw = await asyncio.wait_for(r.read(8192), READ_TIMEOUT)
                dc, dh, sb = _parse_reply(raw)
                cseq += 1
                if dc in ("200", "401"):
                    desc_code, desc_hdr, body, desc_path = dc, dh, sb, path
                    log(W, "DEBUG", f"{ip}:{port}  found on {path!r}")
                    break

        # On 200 with empty SDP (open stream but no media on root path),
        # probe brand fallbacks to find the actual stream sub-path.
        # This normalizes open streams with the same SDP quality as pathfuzz.
        elif desc_code == "200" and not _parse_sdp(body)["valid"]:
            log(W, "DEBUG", f"{ip}:{port}  / → 200 but no media, probing fallbacks")
            fallbacks = paths_for_brand(brand_hint, _GENERIC_FALLBACKS)
            for path in fallbacks:
                w.write((f"DESCRIBE rtsp://{ip}:{port}{path} RTSP/1.0\r\n"
                         f"CSeq: {cseq}\r\nUser-Agent: RaptorValidate/2.0\r\n"
                         f"Accept: application/sdp\r\n\r\n").encode())
                await asyncio.wait_for(w.drain(), 1.0)
                raw = await asyncio.wait_for(r.read(8192), READ_TIMEOUT)
                dc, dh, sb = _parse_reply(raw)
                cseq += 1
                if dc == "200" and _parse_sdp(sb)["valid"]:
                    desc_code, desc_hdr, body, desc_path = dc, dh, sb, path
                    log(W, "DEBUG", f"{ip}:{port}  media found on {path!r}")
                    break
                if dc == "401":
                    # Path needs auth — hand off to passfuzz
                    desc_code, desc_hdr, body, desc_path = dc, dh, sb, path
                    log(W, "DEBUG", f"{ip}:{port}  {path!r} needs auth")
                    break

    except (asyncio.TimeoutError, ConnectionError, OSError):
        log(W, "DOWN", f"{ip}:{port}  connection lost")
        return _result(ip, port, "down", None, None, None, None, "", brand_hint)
    finally:
        w.close()
        try: await w.wait_closed()
        except Exception: pass

    sdp_info   = _parse_sdp(body)
    media_type = sdp_info["media_type"]
    realm      = _extract_realm(desc_hdr)
    server  = desc_hdr.get("server")

    # 200, 401, 404 → route normally
    # 400 → route to pathfuzz (server exists but rejects root; path may work)
    # anything else (500, 503, 451…) → down
    status = desc_code if desc_code in ("200", "401", "404", "400") else "down"

    log(W, status.upper(),
        f"{ip}:{port}  DESCRIBE={desc_code}  "
        f"path={desc_path!r}"
        f"{'  media=' + media_type if media_type else ''}"
        f"{'  realm=' + repr(realm) if realm else ''}")

    return _result(ip, port, status, desc_code, desc_path,
                   realm, server, media_type, brand_hint)


def _extract_realm(hdrs: dict) -> str | None:
    for key in ("www-authenticate", "proxy-authenticate"):
        v = hdrs.get(key, "")
        if 'realm="' in v.lower():
            try:
                return v.lower().split('realm="')[1].split('"')[0]
            except IndexError:
                pass
    return None


def _result(ip, port, status, desc_code, path,
            realm, server, media_type, brand_hint) -> dict:
    return {
        "ip": ip, "port": port, "status": status,
        "describe_code": desc_code,
        "path": path, "realm": realm, "server": server, "media_type": media_type,
        "brand_hint": brand_hint,
        "ts": datetime.now(timezone.utc).isoformat(),
    }
