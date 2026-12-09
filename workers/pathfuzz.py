"""
workers/pathfuzz.py — RTSP path discovery worker.
Receives 404 hits from validate, tries ~100 paths with DESCRIBE,
emits 200 (open) or 401 (auth wall found) for further routing.
"""

import asyncio
from datetime import datetime, timezone

from config import cfg
from workers.logger import log
from workers.brand  import paths_for_brand

CONNECT_TIMEOUT = cfg.PATHFUZZ_CONNECT_TIMEOUT
READ_TIMEOUT    = cfg.PATHFUZZ_READ_TIMEOUT

PATHS = [
    # generic
    "/", "/live", "/live/main", "/live/sub", "/live0", "/live1",
    "/stream", "/stream0", "/stream1", "/stream2",
    "/video", "/video0", "/video1", "/videoMain", "/videoSub",
    "/ch0", "/ch1", "/ch01", "/ch001",
    "/cam", "/cam0", "/cam1", "/camera", "/camera0",
    "/media", "/media0", "/media1",
    "/av0_0", "/av0_1", "/av1_0",
    "/0", "/1", "/2", "/11", "/12", "/21", "/22",
    # Hikvision DS — channels 101..1601 (main substream each)
    "/Streaming/Channels/101", "/Streaming/Channels/102",
    "/Streaming/Channels/201", "/Streaming/Channels/202",
    "/Streaming/Channels/301", "/Streaming/Channels/302",
    "/Streaming/Channels/401", "/Streaming/Channels/402",
    "/Streaming/Channels/501", "/Streaming/Channels/502",
    "/Streaming/Channels/601", "/Streaming/Channels/701",
    "/Streaming/Channels/801", "/Streaming/Channels/901",
    "/Streaming/Channels/1001", "/Streaming/Channels/1101",
    "/Streaming/Channels/1201", "/Streaming/Channels/1301",
    "/Streaming/Channels/1401", "/Streaming/Channels/1501",
    "/Streaming/Channels/1601",
    "/Streaming/Channels/1", "/Streaming/Channels/2",
    "/ISAPI/Streaming/channels/101", "/ISAPI/Streaming/channels/201",
    "/ISAPI/Streaming/channels/301",
    "/h264/ch01/main/av_stream", "/h264/ch01/sub/av_stream",
    "/h264/ch02/main/av_stream", "/h264/ch01/main/av_stream?ptype=tcp",
    # Dahua / IMOU — channels 1..16
    "/cam/realmonitor?channel=1&subtype=0",
    "/cam/realmonitor?channel=1&subtype=1",
    "/cam/realmonitor?channel=2&subtype=0",
    "/cam/realmonitor?channel=3&subtype=0",
    "/cam/realmonitor?channel=4&subtype=0",
    "/cam/realmonitor?channel=5&subtype=0",
    "/cam/realmonitor?channel=6&subtype=0",
    "/cam/realmonitor?channel=7&subtype=0",
    "/cam/realmonitor?channel=8&subtype=0",
    "/cam/realmonitor?channel=9&subtype=0",
    "/cam/realmonitor?channel=10&subtype=0",
    "/cam/realmonitor?channel=11&subtype=0",
    "/cam/realmonitor?channel=12&subtype=0",
    "/cam/realmonitor?channel=13&subtype=0",
    "/cam/realmonitor?channel=14&subtype=0",
    "/cam/realmonitor?channel=15&subtype=0",
    "/cam/realmonitor?channel=16&subtype=0",
    "/cam/realmonitor?channel=1&subtype=0&unicast=true&proto=Onvif",
    # Reolink NVR — previews 01..16
    "/h264Preview_01_main", "/h264Preview_01_sub",
    "/h264Preview_02_main", "/h264Preview_02_sub",
    "/h264Preview_03_main", "/h264Preview_04_main",
    "/h264Preview_05_main", "/h264Preview_06_main",
    "/h264Preview_07_main", "/h264Preview_08_main",
    "/h264Preview_09_main", "/h264Preview_10_main",
    "/h264Preview_11_main", "/h264Preview_12_main",
    "/h264Preview_13_main", "/h264Preview_14_main",
    "/h264Preview_15_main", "/h264Preview_16_main",
    "/h265Preview_01_main",
    # Foscam
    "/videoMain", "/videoSub", "/videoMobile",
    # Uniview
    "/media/video1", "/media/video2",
    "/unicast/c1/s0/live", "/unicast/c1/s1/live",
    # XMEye / generic DVR
    "/user=admin&password=&channel=1&stream=0.sdp",
    # Axis
    "/axis-media/media.amp", "/axis-media/media.amp?videocodec=h264",
    "/mpeg4/media.amp",
    # Samsung / Hanwha
    "/profile1/media.smp", "/profile2/media.smp",
    "/LiveChannel/0/media.smp",
    # Vivotek
    "/live.sdp", "/live2.sdp",
    # misc
    "/main", "/sub", "/main/video", "/sub/video",
    "/live.h264", "/live.mpeg4", "/sdp",
    "/mediainput/h264", "/rtpvideo1",
    "/tcp/av0_0", "/tcp/av0_1",
    "/onvif1", "/onvif2",
]

# deduplicate, preserve order
_s: set = set()
PATHS = [p for p in PATHS if p not in _s and not _s.add(p)]

W = "PATHFUZZ"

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


def _parse_code_body(raw: bytes) -> tuple[str | None, str]:
    text  = raw.decode("utf-8", errors="replace")
    lines = text.split("\r\n")
    code  = None
    if lines and lines[0].startswith("RTSP/"):
        parts = lines[0].split(None, 2)
        if len(parts) >= 2:
            code = parts[1]
    bi = 0
    for i, ln in enumerate(lines):
        if not ln:
            bi = i + 1
            break
    return code, "\r\n".join(lines[bi:])


async def fuzz_paths(ip: str, port: int, brand_hint: str = "—") -> dict:
    """
    Try paths over a SINGLE persistent TCP connection.
    Brand-specific paths are tried first; remaining generic paths follow.
    Returns:
      status    : 'found_200' | 'found_401' | 'dead' | 'no_path'
      paths_200 : list of paths that returned 200
      paths_401 : list of paths that returned 401
    Stops at the first 200+SDP.
    """
    ordered = paths_for_brand(brand_hint, PATHS)
    log(W, "INFO", f"{ip}:{port}  brand={brand_hint}  trying {len(ordered)} paths")

    paths_200:       list[str] = []
    paths_401:       list[str] = []
    found_media_type: str      = ""

    try:
        r, w = await asyncio.wait_for(
            asyncio.open_connection(ip, port), timeout=CONNECT_TIMEOUT
        )
    except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
        log(W, "DEAD", f"{ip}:{port}  connect failed")
        return _result(ip, port, "dead", paths_200, paths_401, found_media_type)

    try:
        for cseq, path in enumerate(ordered, start=1):
            try:
                w.write((f"DESCRIBE rtsp://{ip}:{port}{path} RTSP/1.0\r\n"
                         f"CSeq: {cseq}\r\nUser-Agent: RaptorPathFuzz/2.0\r\n"
                         f"Accept: application/sdp\r\n\r\n").encode())
                await asyncio.wait_for(w.drain(), 1.0)
                raw  = await asyncio.wait_for(r.read(8192), READ_TIMEOUT)
                code, body = _parse_code_body(raw)
            except (asyncio.TimeoutError, OSError, ConnectionError):
                log(W, "DEAD", f"{ip}:{port}  connection lost at {path!r}")
                break

            if not code:
                break

            if code == "200":
                paths_200.append(path)
                sdp_info = _parse_sdp(body)
                log(W, "200",
                    f"{ip}:{port}  PATH={path!r}"
                    f"{'  [' + sdp_info['media_type'] + ']' if sdp_info['media_type'] else '  [no-SDP]'}")
                if sdp_info["valid"]:
                    found_media_type = sdp_info["media_type"]
                    break
            elif code == "401":
                paths_401.append(path)
                log(W, "401", f"{ip}:{port}  PATH={path!r}")
            else:
                log(W, "DEBUG", f"{ip}:{port}  PATH={path!r}  → {code}")

    finally:
        w.close()
        try: await w.wait_closed()
        except Exception: pass

    if paths_200:
        status = "found_200"
        log(W, "DONE", f"{ip}:{port}  ★ open paths={paths_200}  auth={len(paths_401)}")
    elif paths_401:
        status = "found_401"
        log(W, "DONE", f"{ip}:{port}  ● auth wall  401_paths={paths_401[:3]}")
    else:
        status = "no_path"
        log(W, "DONE", f"{ip}:{port}  ○ no valid path found")

    return _result(ip, port, status, paths_200, paths_401, found_media_type)


def _result(ip, port, status, paths_200, paths_401, media_type="") -> dict:
    return {
        "ip": ip, "port": port, "status": status,
        "paths_200": paths_200, "paths_401": paths_401,
        "media_type": media_type,
        "ts": datetime.now(timezone.utc).isoformat(),
    }
