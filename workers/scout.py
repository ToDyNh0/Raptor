"""
workers/scout.py — RTSP IPv4 scanner worker.
Picks random /16 blocks, probes every host on 554/8554 with OPTIONS,
and puts confirmed RTSP hits into the operator's validate queue.

Shows a live progress line with IPs/sec, ETA, and hit count.
"""

import asyncio
import json
import random
from datetime import datetime, timezone

from config import cfg
from workers.logger import log, progress, clear_progress
from workers.brand  import detect_brand

# Primary ports always scanned; extra ports only when configured in .env
RTSP_PORTS      = tuple(dict.fromkeys(cfg.SCOUT_PORTS + cfg.SCOUT_EXTRA_PORTS))
_PRIMARY_PORTS  = frozenset(cfg.SCOUT_PORTS)   # silent-banner filter applies only here
CONNECT_TIMEOUT = cfg.SCOUT_CONNECT_TIMEOUT
BANNER_TIMEOUT  = cfg.SCOUT_BANNER_TIMEOUT
DEFAULT_CONC    = cfg.SCOUT_CONCURRENCY

_SKIP = frozenset([
    0, 3, 10, 13, 15, 18, 20, 34, 35, 40, 52, 54, 99, 100, 104,
    127, 130, 131, 132, 140, 144, 147, 155, 161, 162, 169, 172,
    192, 198, 203, 214, 215,
])

W = "SCOUT"


# ── helpers ───────────────────────────────────────────────────────────────────
def is_reserved(a: int, b: int) -> bool:
    if a in _SKIP or a >= 224:          return True
    if a == 100 and 64 <= b <= 127:     return True
    if a == 169 and b == 254:           return True
    if a == 172 and 16 <= b <= 31:      return True
    if a == 192 and b in (0, 168):      return True
    if a == 198 and b in (18, 19, 51):  return True
    return False


def all_blocks_shuffled() -> list[tuple[int, int]]:
    """Return all valid /16 blocks in random order (generated once at startup)."""
    blocks = [
        (a, b) for a in range(1, 224) for b in range(0, 256)
        if not is_reserved(a, b)
    ]
    random.shuffle(blocks)
    return blocks


def pick_block(seen: set) -> tuple[int, int]:
    while True:
        a, b = random.randint(1, 223), random.randint(0, 255)
        if not is_reserved(a, b) and f"{a}.{b}" not in seen:
            return a, b


# ── single host probe ─────────────────────────────────────────────────────────
async def _probe(ip: str, port: int, stats: dict) -> dict | None:
    try:
        r, w = await asyncio.wait_for(
            asyncio.open_connection(ip, port), timeout=CONNECT_TIMEOUT
        )
    except asyncio.TimeoutError:
        stats["timeout"] += 1; stats["total"] += 1; return None
    except (ConnectionRefusedError, OSError):
        stats["refused"] += 1; stats["total"] += 1; return None

    banner        = ""
    banner_timed_out = False
    try:
        req = (f"OPTIONS rtsp://{ip}:{port}/ RTSP/1.0\r\n"
               f"CSeq: 1\r\nUser-Agent: RaptorScout/2.0\r\n\r\n")
        w.write(req.encode())
        await asyncio.wait_for(w.drain(), 1.0)
        raw = await asyncio.wait_for(r.read(2048), BANNER_TIMEOUT)
        banner = raw.decode("utf-8", errors="replace")
    except asyncio.TimeoutError:
        banner_timed_out = True   # firewall/blackhole — held connection open silently
    except Exception:
        pass
    finally:
        w.close()
        try: await w.wait_closed()
        except Exception: pass

    stats["open"] += 1
    stats["total"] += 1

    # Reject non-RTSP banners immediately
    if banner.startswith("HTTP/") or banner.startswith("SSH-"):
        return None

    is_rtsp = "RTSP/" in banner

    hit: dict = {
        "ip": ip, "port": port,
        "ts": datetime.now(timezone.utc).isoformat(),
        "rtsp": is_rtsp,
        "server": None, "code": None, "realm": None,
        "brand_hint": "—",
        "silent": False,
    }
    for line in banner.split("\r\n"):
        ll = line.lower()
        if ll.startswith("server:"):
            hit["server"] = line[7:].strip()
        elif ll.startswith("www-authenticate:") and 'realm="' in ll:
            try:
                hit["realm"] = ll.split('realm="')[1].split('"')[0]
            except IndexError:
                pass
        elif line.startswith("RTSP/"):
            parts = line.split(None, 2)
            if len(parts) >= 2:
                hit["code"] = parts[1]

    # Enrich with brand hint from whatever we got
    hit["brand_hint"] = detect_brand(
        server=hit["server"] or "",
        realm=hit["realm"]   or "",
    )

    if is_rtsp:
        return hit

    # Silent DVR: TCP opened, our OPTIONS drained immediately (camera received it
    # but sent nothing back — not a timeout blackhole), primary port only.
    # These cameras typically only respond to DESCRIBE, not OPTIONS.
    # Validate will probe them directly with DESCRIBE.
    if (not banner_timed_out
            and banner == ""
            and port in _PRIMARY_PORTS):
        hit["silent"] = True
        return hit

    return None


# ── live progress renderer ────────────────────────────────────────────────────
def _fmt_eta(seconds: float) -> str:
    if seconds < 0 or seconds > 86400:
        return "???"
    if seconds < 60:
        return f"{seconds:.0f}s"
    if seconds < 3600:
        return f"{seconds/60:.1f}m"
    return f"{seconds/3600:.1f}h"


def _progress_bar(done: int, total: int, width: int = 24) -> str:
    pct    = done / total if total > 0 else 0
    filled = int(width * pct)
    return "█" * filled + "░" * (width - filled)


async def _progress_task(label: str, block_stats: dict,
                         total_probes: int, t0: float,
                         stop: asyncio.Event) -> None:
    loop = asyncio.get_running_loop()
    while not stop.is_set():
        await asyncio.sleep(0.4)
        done    = block_stats.get("total", 0)
        hits    = block_stats.get("hits", 0)
        to      = block_stats.get("timeout", 0)
        elapsed = loop.time() - t0
        rate    = done / elapsed if elapsed > 0 else 0
        eta     = _fmt_eta((total_probes - done) / rate) if rate > 0 else "???"
        pct     = done / total_probes * 100 if total_probes > 0 else 0
        bar     = _progress_bar(done, total_probes)

        progress(
            f"\033[96m⚡ SCOUT\033[0m {label}  "
            f"[{bar}] \033[97m{pct:5.1f}%\033[0m  "
            f"{done:,}/{total_probes:,}  "
            f"\033[92m{rate:,.0f} IP/s\033[0m  "
            f"ETA \033[93m{eta}\033[0m  "
            f"hits=\033[92m{hits}\033[0m  "
            f"to={to}"
        )


# ── block scanner ─────────────────────────────────────────────────────────────
async def probe_block(a: int, b: int,
                      out_queue: asyncio.Queue,
                      hits_file,
                      stats_global: dict,
                      concurrency: int = DEFAULT_CONC) -> int:
    """
    Probe a.b.0.0/16, write each RTSP hit to hits_file and push to out_queue.
    Returns number of hits found.
    """
    total_probes = 254 * 256 * len(RTSP_PORTS)
    label        = f"{a}.{b}.0.0/16"
    log(W, "INFO", f"Block {label}  {total_probes:,} probes  conc={concurrency}")

    # per-block stats (also fed into stats_global live)
    block_stats: dict = {"total": 0, "open": 0, "timeout": 0, "refused": 0, "hits": 0}
    block_hits: list[dict] = []

    q: asyncio.Queue = asyncio.Queue(maxsize=concurrency * 4)

    async def producer():
        for c in range(256):
            for d in range(1, 255):
                for port in RTSP_PORTS:
                    await q.put((f"{a}.{b}.{c}.{d}", port))
        for _ in range(concurrency):
            await q.put(None)

    async def worker():
        while True:
            item = await q.get()
            if item is None:
                return
            ip, port = item
            prev_total = block_stats.get("total", 0)
            hit = await _probe(ip, port, block_stats)
            # _probe increments block_stats["total"] by 1; mirror to global
            stats_global["total"] = stats_global.get("total", 0) + (block_stats["total"] - prev_total)
            if hit:
                block_hits.append(hit)
                block_stats["hits"] += 1
                stats_global["hits"] = stats_global.get("hits", 0) + 1
                hits_file.write(json.dumps(hit, ensure_ascii=False) + "\n")
                hits_file.flush()
                await out_queue.put(hit)
                log(W, "HIT",
                    f"{ip}:{port}  code={hit['code']}  "
                    f"server={hit['server']!r}  realm={hit['realm']!r}")

    loop = asyncio.get_running_loop()
    t0   = loop.time()

    stop_progress = asyncio.Event()
    prog_task = asyncio.create_task(
        _progress_task(label, block_stats, total_probes, t0, stop_progress)
    )

    try:
        await asyncio.gather(
            asyncio.create_task(producer()),
            *[asyncio.create_task(worker()) for _ in range(concurrency)],
        )
    finally:
        stop_progress.set()
        prog_task.cancel()
        try: await prog_task
        except asyncio.CancelledError: pass
        clear_progress()

    elapsed = loop.time() - t0
    rate    = block_stats["total"] / elapsed if elapsed > 0 else 0
    to_pct  = block_stats["timeout"] / block_stats["total"] * 100 if block_stats["total"] else 0

    log(W, "DONE",
        f"Block {label}  {elapsed:.0f}s  {rate:.0f} IP/s  "
        f"open={block_stats['open']}  hits={len(block_hits)}  "
        f"timeout={block_stats['timeout']} ({to_pct:.0f}%)")

    stats_global["blocks"] = stats_global.get("blocks", 0) + 1
    # expose per-block metrics for auto-tuner and block-summary notifications
    stats_global["last_to_pct"] = to_pct
    stats_global["last_rate"]   = rate
    stats_global["last_open"]    = block_stats["open"]
    stats_global["last_elapsed"] = elapsed
    stats_global["last_hits"]    = len(block_hits)

    return len(block_hits)
