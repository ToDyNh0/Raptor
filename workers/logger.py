"""
workers/logger.py — colored, timestamped console logger for all Raptor workers.
Thread-safe (asyncio + threading safe via a plain lock on stdout).

Supports a live progress line at the bottom of the terminal:
  - progress(msg)       overwrite bottom line in-place
  - clear_progress()    erase the bottom line
  - log()/log_banner()  automatically clear + redraw progress around output
"""

import sys
import threading
from datetime import datetime
from pathlib import Path

_lock          = threading.Lock()
_log_file      = None   # set via set_log_file()
_progress_line = ""     # current in-place progress text, "" = none active

RESET = "\033[0m"
BOLD  = "\033[1m"


# ── file helpers ──────────────────────────────────────────────────────────────
def set_log_file(path: str | Path) -> None:
    global _log_file
    _log_file = open(path, "a", encoding="utf-8", buffering=1)


def close_log_file() -> None:
    global _log_file
    if _log_file:
        try: _log_file.close()
        except Exception: pass
        _log_file = None


# ── colors ────────────────────────────────────────────────────────────────────
_WORKER = {
    "SCOUT":    "\033[96m",   # bright cyan
    "VALIDATE": "\033[93m",   # bright yellow
    "PATHFUZZ": "\033[95m",   # bright magenta
    "PASSFUZZ": "\033[91m",   # bright red
    "OPERATOR": "\033[92m",   # bright green
    "INDEX":    "\033[94m",   # bright blue
    "TUNE":     "\033[97m",   # white
}

_LEVEL = {
    "INFO":  "",
    "DEBUG": "\033[90m",
    "WARN":  "\033[33m",
    "ERROR": "\033[91m" + BOLD,
    "DONE":  "\033[92m",
    "HIT":   "\033[92m" + BOLD,
    "DOWN":  "\033[90m",
    "200":   "\033[92m" + BOLD,
    "401":   "\033[33m",
    "404":   "\033[90m",
    "DEAD":  "\033[90m",
    "TUNE":  "\033[97m" + BOLD,
    "FRAME": "\033[94m" + BOLD,
}


# ── core log ──────────────────────────────────────────────────────────────────
def log(worker: str, level: str, msg: str) -> None:
    wc    = _WORKER.get(worker.upper(), "")
    lc    = _LEVEL.get(level.upper(), "")
    ts    = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    plain = f"[{ts}] [{worker.upper():8s}] [{level:>5s}] {msg}\n"
    with _lock:
        _clear_progress_unsafe()
        sys.stdout.write(
            f"{wc}[{ts}] [{worker.upper():8s}]{RESET} "
            f"{lc}[{level:>5s}]{RESET} "
            f"{msg}\n"
        )
        _redraw_progress_unsafe()
        sys.stdout.flush()
        if _log_file:
            _log_file.write(plain)


def log_banner(lines: list[str], width: int = 76) -> None:
    border = "═" * (width - 2)
    ts     = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    with _lock:
        _clear_progress_unsafe()
        sys.stdout.write(f"\033[92m╔{border}╗{RESET}\n")
        if _log_file:
            _log_file.write(f"[{ts}] [BANNER  ]\n")
        for line in lines:
            pad = width - 4 - len(line)
            sys.stdout.write(
                f"\033[92m║ {RESET}{line}{' ' * max(pad, 0)}\033[92m ║{RESET}\n"
            )
            if _log_file:
                _log_file.write(f"  {line}\n")
        sys.stdout.write(f"\033[92m╚{border}╝{RESET}\n")
        _redraw_progress_unsafe()
        sys.stdout.flush()


# ── progress line ─────────────────────────────────────────────────────────────
def progress(msg: str) -> None:
    """Overwrite the terminal's current line with a live progress update."""
    global _progress_line
    with _lock:
        _progress_line = msg
        sys.stdout.write(f"\r\033[K{msg}")
        sys.stdout.flush()


def clear_progress() -> None:
    """Erase the progress line."""
    global _progress_line
    with _lock:
        _clear_progress_unsafe()
        _progress_line = ""
        sys.stdout.flush()


# ── internals (call only while holding _lock) ─────────────────────────────────
def _clear_progress_unsafe() -> None:
    if _progress_line:
        sys.stdout.write("\r\033[K")


def _redraw_progress_unsafe() -> None:
    if _progress_line:
        sys.stdout.write(_progress_line)
