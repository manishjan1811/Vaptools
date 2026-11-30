#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Web Pentest Bootstrapper (Linux/macOS)

Fixed version:
- strict sequential execution for install flows
- corrected dry-run return values
- corrected ownership/chown handling
- corrected CMake invocation for urldedupe
- improved PATH handling after resolving real user/home
- improved shell profile updates for bash/zsh/profile
- stronger return-code checking and summary accuracy
- safer pipx/bootstrap handling
- clearer failure reporting

Hardening pass (sandbox-tested on Kali + Ubuntu):
- --check / --uninstall / --prune never touch the system (no apt, no Go install)
- exit code 1 when anything FAILED/MISSING (0 only when all selected tools are OK)
- python repos: correct entry scripts, pip-installable repos (waymore, ParamSpider)
- rustscan/feroxbuster: arch-aware prebuilt binaries, cargo/rustup fallback, ~/.cargo/bin on PATH
- Go: official go.dev tarball (sha256-verified) when distro Go is too old
- pipx via distro package (PEP 668 safe); venv fallback kept
- profile-aware special tools; de-duplicated summary; SKIP rows collapsed
- line-buffered output + install log (<tools-dir>/install.log); retries and network timeouts
- root-safe (no sudo needed when already root); sudo keep-alive; Ctrl-C handler with recovery hint
- optional pins.json (next to the script) for reproducible versions
"""

import argparse
import getpass
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path
from typing import Optional, Tuple

if hasattr(signal, "SIGPIPE"):
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)   # `| head` must not print a traceback

try:
    sys.stdout.reconfigure(line_buffering=True)
    sys.stderr.reconfigure(line_buffering=True)
except Exception:
    pass

# Network robustness for every child process (git / pip / go / curl-based tools)
os.environ.setdefault("GIT_HTTP_LOW_SPEED_LIMIT", "1000")
os.environ.setdefault("GIT_HTTP_LOW_SPEED_TIME", "60")
os.environ.setdefault("GIT_TERMINAL_PROMPT", "0")
os.environ.setdefault("PIP_DEFAULT_TIMEOUT", "60")
os.environ.setdefault("PIP_RETRIES", "5")
os.environ.setdefault("PIP_DISABLE_PIP_VERSION_CHECK", "1")

# ============================================================================
#  CLI + UI layer (plain ANSI, no third-party dependency - works on a fresh VM)
# ============================================================================
VERSION = "2.1"
DEFAULT_LOG_NOTE = "<tools-dir>/install.log"


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # styled, short, actionable
        sys.stderr.write(f"\n  \033[1;31m✘ {message}\033[0m\n  Try:  python3 {Path(sys.argv[0]).name} --help\n\n")
        sys.exit(2)


parser = _Parser(add_help=False)
parser.add_argument("-h", "--help", action="store_true")
parser.add_argument("--check", action="store_true")
parser.add_argument("--yes", "-y", action="store_true")
parser.add_argument("--tools-dir", default=None)
parser.add_argument("--json", action="store_true")
parser.add_argument("--profile", choices=["lite", "recon", "bugbro", "full"], default="full")
parser.add_argument("--upgrade-system", action="store_true")
parser.add_argument("--tui", action="store_true")
parser.add_argument("--dry-run", action="store_true")
parser.add_argument("--self-update", action="store_true")
parser.add_argument("--uninstall", default=None)
parser.add_argument("--prune", action="store_true")
parser.add_argument("--no-verify", action="store_true")
parser.add_argument("--only", default=None)
parser.add_argument("--bin-dir", default=None)
parser.add_argument("--no-system-packages", action="store_true")
parser.add_argument("--repair", action="store_true")
parser.add_argument("--list", action="store_true")
parser.add_argument("--verbose", "-v", action="store_true")
parser.add_argument("--no-color", action="store_true")
args = parser.parse_args()

DRY_RUN = args.dry_run
IS_TTY = sys.stdout.isatty() and not args.json
USE_COLOR = (IS_TTY or bool(os.environ.get("FORCE_COLOR"))) and not args.json and not args.no_color and "NO_COLOR" not in os.environ
UTF = "utf" in (getattr(sys.stdout, "encoding", "") or "").lower()


def _c(code: str) -> str:
    return f"\033[{code}m" if USE_COLOR else ""


RED, GREEN, YELLOW, BLUE = _c("1;31"), _c("1;32"), _c("1;33"), _c("1;34")
CYAN, MAGENTA, GRAY = _c("1;36"), _c("1;35"), _c("90")
BOLD, DIM, NC = _c("1"), _c("2"), _c("0")

if UTF:
    I_OK, I_FAIL, I_WARN, I_SKIP, I_RUN, I_HEAL, I_ARROW, I_DOT = "✔", "✘", "▲", "○", "●", "↻", "›", "·"
    I_TO = "→"
    BOX = dict(tl="╭", tr="╮", bl="╰", br="╯", h="─", v="│", bar="━")
    FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
else:
    I_OK, I_FAIL, I_WARN, I_SKIP, I_RUN, I_HEAL, I_ARROW, I_DOT = "+", "x", "!", "-", "*", "~", ">", "."
    I_TO = "->"
    BOX = dict(tl="+", tr="+", bl="+", br="+", h="-", v="|", bar="=")
    FRAMES = "|/-\\"

_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def vlen(s: str) -> int:
    return len(_ANSI.sub("", s))


def term_width() -> int:
    try:
        return max(60, min(shutil.get_terminal_size((100, 20)).columns, 110))
    except Exception:
        return 100


def clip(s: str, n: int) -> str:
    plain = _ANSI.sub("", s)
    return s if len(plain) <= n else plain[: max(0, n - 1)] + "…"


def fmt_dur(sec: float) -> str:
    sec = int(sec)
    if sec < 60:
        return f"{sec}s"
    m, s = divmod(sec, 60)
    return f"{m}m{s:02d}s" if m < 60 else f"{m // 60}h{m % 60:02d}m"


SUMMARY = []
ENV_INFO = {}
LOCK = threading.Lock()
HEALED = []          # [(tool, reason)] broken tools that were removed and reinstalled
INSTALL_LOG = None
_LOGFH = None
T_START = time.time()
_PHASE = {"t0": None, "name": None}
_LAST_ROW_T = [time.time()]
TOTAL_TOOLS = [0]    # filled once the profile is known (drives the progress counters)


def _flog(text: str):
    if _LOGFH:
        try:
            _LOGFH.write(time.strftime("%H:%M:%S ") + _ANSI.sub("", text).rstrip("\n") + "\n")
            _LOGFH.flush()
        except Exception:
            pass


_PENDING_TITLE = [None]
PHASE_SKIPS = []     # tools of the current phase that were already installed and healthy


def _flush_title():
    t = _PENDING_TITLE[0]
    if t is not None:
        _PENDING_TITLE[0] = None
        if not args.json:
            print(t)


def _out(s: str = ""):
    if not args.json:
        _flush_title()          # a phase header appears only once the phase has something to say
        print(s)


def ok_installed(name: str, where: Optional[str] = None):
    """One uniform success line: '✔ naabu  installed 12s  → /usr/local/bin/naabu'."""
    took = time.time() - _LAST_ROW_T[0]
    t = f" {fmt_dur(took)}" if took >= 3 else ""
    _flog(f"[ok] {name} installed{t} {where or ''}")
    _out(f"  {GREEN}{I_OK}{NC} {name}  {GRAY}installed{t}" + (f"  {I_TO} {where}" if where else "") + NC)


def skip_ok(name: str):
    """Tool is already installed and healthy: no line of its own, it is listed once at the end of the phase."""
    _flog(f"[ok] {name}: already present and healthy")
    PHASE_SKIPS.append(name)


def progress_str() -> str:
    total = TOTAL_TOOLS[0]
    if not total:
        return ""
    done = sum(1 for r in SUMMARY if r["status"] != "SKIP")
    return f"{done}/{total}"


def hr():
    _out(f"{GRAY}{BOX['h'] * min(term_width(), 78)}{NC}")


def _close_phase():
    if PHASE_SKIPS and not args.json:
        names = " ".join(PHASE_SKIPS)
        w = min(term_width(), 78) - 8
        head = f"  {GREEN}{I_OK}{NC} {len(PHASE_SKIPS)} already installed & healthy  "
        _out(head + f"{GRAY}{clip(names, max(10, w - vlen(head) + 6))}{NC}")
        del PHASE_SKIPS[:]
    if _PHASE["t0"] is not None and not _PENDING_TITLE[0]:
        took = time.time() - _PHASE["t0"]
        if took >= 5 and not args.json:
            _out(f"  {GRAY}{BOX['bl']}{BOX['h']} {_PHASE['name']} finished in {fmt_dur(took)}{NC}")
        _PHASE["t0"] = None


def title(s: str):
    """Phase header:  ━━ Go tools ━━━━━━━━━━━━━━━━━━━━━━━━━━━━ 12/49"""
    _close_phase()
    _flog(f"=== {s}")
    _PHASE["t0"], _PHASE["name"] = time.time(), s
    _LAST_ROW_T[0] = time.time()
    if args.json:
        return
    prog = progress_str()
    right = f" {prog} " if prog else ""
    w = min(term_width(), 78)
    left = f"{BOX['bar'] * 2} {s} "
    fill = max(2, w - vlen(left) - vlen(right))
    _PENDING_TITLE[0] = f"\n{CYAN}{left}{BOX['bar'] * fill}{NC}{GRAY}{right}{NC}"


def log(s: str):
    _flog(f"-> {s}")
    _out(f"  {GRAY}{I_ARROW} {s}{NC}")


def ok(s: str):
    _flog(f"[ok] {s}")
    _out(f"  {GREEN}{I_OK}{NC} {s}")


def warn(s: str):
    _flog(f"[warn] {s}")
    _out(f"  {YELLOW}{I_WARN}{NC} {s}")


def err(s: str):
    _flog(f"[err] {s}")
    _out(f"  {RED}{I_FAIL}{NC} {s}")


def detail(s: str):
    _flog(f"   {s}")
    _out(f"    {GRAY}{s}{NC}")


def box(lines, color=None, title_txt=""):
    """Rounded box around lines (list of str)."""
    color = color if color is not None else GRAY
    w = min(term_width(), 78) - 4
    head = f" {title_txt} " if title_txt else ""
    _out(f"  {color}{BOX['tl']}{BOX['h']}{head}{BOX['h'] * max(1, w - vlen(head) - 1)}{BOX['tr']}{NC}")
    for ln in lines:
        text = clip(ln, w - 2)
        pad = " " * max(0, w - 2 - vlen(text))
        _out(f"  {color}{BOX['v']}{NC} {text}{pad} {color}{BOX['v']}{NC}")
    _out(f"  {color}{BOX['bl']}{BOX['h'] * w}{BOX['br']}{NC}")


# ---- friendly explanations for the most common failures -------------------------------
HINTS = [
    (r"requires go >= ?[\d.]+|toolchain upgrade needed", "Go is too old for this tool. The installer normally installs the official Go; re-run to retry."),
    (r"Could not resolve host|Temporary failure in name resolution|Name or service not known|Network is unreachable", "DNS/network problem. Check internet, VPN or proxy and re-run (finished tools are skipped)."),
    (r"Connection timed out|Operation timed out|timed out|Connection reset|TLS|SSL", "Slow or unstable network. Re-run - it resumes where it stopped."),
    (r"Unable to locate package|has no installation candidate|No match for argument|target not found", "Package is not in this distro's repositories; a fallback (Go/release binary) is tried automatically."),
    (r"externally-managed-environment", "PEP 668: system Python is protected. The installer uses venvs/pipx instead; nothing to do."),
    (r"Permission denied|Operation not permitted", "Permission problem. Run as a sudo-capable user (not with a read-only HOME)."),
    (r"No space left on device", "Disk is full. Free some space and re-run."),
    (r"dpkg was interrupted|Could not get lock|dpkg frontend lock", "Another apt/dpkg process is running or was interrupted: sudo dpkg --configure -a && sudo apt-get -f install"),
    (r"unknown revision|invalid version|no matching versions|reading .*: 404", "That version/tag does not exist. Check PIN_<tool> / pins.json (or remove the pin)."),
    (r"404|Not Found", "Download URL no longer exists (project moved/renamed). Update the version/URL in the script."),
    (r"Exec format error|wrong ELF class|cannot execute binary", "Binary is for another CPU architecture."),
]


def explain(text: str) -> Optional[str]:
    for pat, msg in HINTS:
        if re.search(pat, text or "", re.I):
            return msg
    return None


def describe(shown: str) -> str:
    """Short human label for a command line (shown in the spinner / non-tty log)."""
    t = shown.replace("sudo ", "", 1) if shown.startswith("sudo ") else shown
    m = re.search(r"go install (?:-v )?(\S+)", t)
    if m:
        parts = [p for p in m.group(1).split("@")[0].split("/") if p]
        name = parts[-1] if not re.fullmatch(r"v\d+", parts[-1]) else parts[-2]
        return f"go install {name}"
    if t.startswith("apt-get update"):
        return "apt update"
    if t.startswith("apt-get upgrade"):
        return "apt upgrade (can take a few minutes)"
    m = re.match(r"apt-get install (?:-y )?(?:--reinstall )?(?:-y )?(.+)", t)
    if m:
        pk = m.group(1).replace("-y ", "").split()
        return "apt install " + " ".join(pk[:4]) + (f" +{len(pk) - 4} more" if len(pk) > 4 else "")
    if t.startswith("dpkg"):
        return "dpkg " + " ".join(t.split()[1:3])
    if t.startswith("git clone"):
        return "git clone " + Path(t.split()[-1]).name.rsplit("_", 1)[0]
    if "pip install" in t:
        return "pip install " + " ".join(x for x in t.split("pip install", 1)[1].split()[:3] if not x.startswith("-"))
    if t.startswith("cmake --build") or t.startswith("make"):
        return "compiling (" + t.split()[0] + ")"
    if t.startswith("cmake"):
        return "cmake configure"
    if "cargo" in t and "install" in t:
        return "cargo build " + t.split()[-1] + " (several minutes)"
    if t.startswith("brew"):
        return "brew " + " ".join(t.split()[1:3])
    if t.startswith("sh ") and "rustup" in t:
        return "installing Rust toolchain (rustup)"
    if t.startswith("tar "):
        return "extracting archive"
    if t.startswith("find ") and "chown" in t:
        return "fixing file ownership"
    if t.startswith("unzip"):
        return "extracting archive"
    if t.startswith("go env") or "go env" in t:
        return "configuring Go"
    return clip(t, 60)


_LONG_PREFIXES = ("go install", "apt ", "dpkg", "git clone", "pip install", "compiling", "cmake", "cargo build", "brew", "installing Rust", "extracting")


def is_long_step(label: str) -> bool:
    return label.startswith(_LONG_PREFIXES)


def show_failure(label: str, rc: int, tail_lines):
    lines = [l.rstrip() for l in tail_lines if l.strip()][-8:]
    _flog(f"[fail] {label} rc={rc}")
    if args.json:
        return
    err(f"{label} {GRAY}(exit {rc}){NC}")
    if lines:
        box([f"{GRAY}{l}{NC}" for l in lines], RED, "last output")
    hint = explain("\n".join(tail_lines))
    if hint:
        _out(f"    {YELLOW}{I_ARROW} hint:{NC} {hint}")
    if INSTALL_LOG:
        _out(f"    {GRAY}full log: {INSTALL_LOG}{NC}")


class Spinner:
    """One live status line while a long command runs: frame, label, elapsed, progress, last output."""

    def __init__(self, label: str):
        self.label, self.last = label, ""
        self.t0 = time.time()
        self.stop_ev = threading.Event()
        self.thread = None
        self.active = IS_TTY and not args.verbose and not args.json

    def start(self):
        if not self.active:
            return
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def update(self, line: str):
        self.last = line.strip()

    def _loop(self):
        if self.stop_ev.wait(0.5):      # quick commands never flash a spinner
            return
        _flush_title()
        i = 0
        while not self.stop_ev.is_set():
            w = term_width() - 2
            prog = progress_str()
            head = f"  {CYAN}{FRAMES[i % len(FRAMES)]}{NC} {self.label}  {GRAY}{fmt_dur(time.time() - self.t0)}{NC}" + (f"  {GRAY}[{prog}]{NC}" if prog else "")
            room = w - vlen(head) - 3
            tail = f"  {GRAY}{clip(self.last, room)}{NC}" if room > 10 and self.last else ""
            sys.stdout.write("\r\033[K" + head + tail)
            sys.stdout.flush()
            i += 1
            self.stop_ev.wait(0.1)

    def stop(self):
        if not self.active:
            return
        self.stop_ev.set()
        if self.thread:
            self.thread.join(timeout=1)
        sys.stdout.write("\r\033[K")
        sys.stdout.flush()


# ---- summary --------------------------------------------------------------------------
def summary_row(tool, status, note="-", path=None, version=None):
    now = time.time()
    secs = now - _LAST_ROW_T[0]
    _LAST_ROW_T[0] = now
    row = {"tool": tool, "status": status, "note": note, "path": path, "version": version, "secs": round(secs, 1)}
    with LOCK:
        for i, old in enumerate(SUMMARY):
            if old["tool"] == tool:
                # a real result (OK/FAILED/...) must never be hidden by a later SKIP
                if status == "SKIP" and old["status"] != "SKIP":
                    return
                row["secs"] = round(old.get("secs", 0) + secs, 1)
                SUMMARY[i] = row
                return
        SUMMARY.append(row)


BAD_STATES = ("FAILED", "MISSING", "WARN", "BROKEN", "OUTDATED")


def exit_code() -> int:
    """0 only if nothing selected for install FAILED / is MISSING / BROKEN."""
    return 1 if any(r["status"] in BAD_STATES for r in SUMMARY) else 0


def category_of(tool: str) -> str:
    try:
        return CATEGORY_MAP.get(tool, "Other")
    except NameError:
        return "Other"


ICON = {"OK": (GREEN, "I_OK"), "FAILED": (RED, "I_FAIL"), "MISSING": (RED, "I_FAIL"), "BROKEN": (RED, "I_FAIL"),
        "WARN": (YELLOW, "I_WARN"), "SKIP": (GRAY, "I_SKIP"), "REMOVED": (CYAN, "I_OK"), "NOTFOUND": (YELLOW, "I_WARN"),
        "OUTDATED": (YELLOW, "I_WARN")}


def print_summary(final: bool = True):
    if args.json:
        print(json.dumps({"environment": ENV_INFO, "summary": SUMMARY, "healed": [{"tool": t, "reason": w} for t, w in HEALED],
                          "exit_code": exit_code(), "log": INSTALL_LOG}, indent=2))
        return
    _close_phase()
    title("Summary")
    skipped = [r for r in SUMMARY if r["status"] == "SKIP"]
    shown = [r for r in SUMMARY if r["status"] != "SKIP"]
    healed_names = {t for t, _ in HEALED}
    w = min(term_width(), 100)
    groups = {}
    for r in shown:
        groups.setdefault(category_of(r["tool"]), []).append(r)
    order = ["Go tools", "System packages", "Source builds", "Python tools", "Extra binaries", "Other"]
    for cat in sorted(groups, key=lambda c: order.index(c) if c in order else 99):
        rows = groups[cat]
        n_ok = sum(1 for r in rows if r["status"] in ("OK", "REMOVED"))
        _out(f"\n  {BOLD}{cat}{NC} {GRAY}{n_ok}/{len(rows)}{NC}")
        for r in rows:
            col, ic = ICON.get(r["status"], (GRAY, "I_DOT"))
            icon = globals()[ic]
            if r["tool"] in healed_names and r["status"] == "OK":
                col, icon = CYAN, I_HEAL
            ver = clip(((r.get("version") or "").replace("version", "").strip() if (r.get("version") or "") != "-" else ""), 24)
            if r["status"] in ("FAILED", "BROKEN", "MISSING", "WARN", "REMOVED", "NOTFOUND", "OUTDATED"):
                where = f"{RED if r['status'] != 'REMOVED' else CYAN}{clip(r['note'] or r['status'], w - 36)}{NC}"
            else:
                where = f"{GRAY}{clip(r['path'] or r['note'] or '-', w - 36)}{NC}"
            secs = f"{GRAY}{fmt_dur(r['secs'])}{NC}" if r.get("secs", 0) >= 3 else ""
            _out(f"   {col}{icon}{NC} {r['tool']:<16} {GRAY}{ver:<24}{NC} {where}  {secs}")
    total = len(shown)
    n_ok = sum(1 for r in shown if r["status"] == "OK")
    n_removed = sum(1 for r in shown if r["status"] == "REMOVED")
    bad = [r for r in shown if r["status"] in BAD_STATES]
    notfound = [r for r in shown if r["status"] == "NOTFOUND"]
    fixed = [(t, wy) for t, wy in HEALED if any(r["tool"] == t and r["status"] == "OK" for r in SUMMARY)]
    elapsed = fmt_dur(time.time() - T_START)
    _out("")
    lines = []
    if not bad:
        head_col, head = GREEN, f"{I_OK}  {n_ok} of {total} tools installed and healthy" if total else f"{I_OK}  Nothing to do"
        if args.uninstall:
            head = f"{I_OK}  {n_removed} removed" + (f"   {I_WARN} {len(notfound)} not found: " + ", ".join(r["tool"] for r in notfound) if notfound else "")
        elif args.prune:
            head = f"{I_OK}  Prune done"
    else:
        head_col = RED if n_ok == 0 else YELLOW
        head = f"{I_WARN}  {n_ok} of {total} OK   {I_FAIL} {len(bad)} need attention"
    lines.append(f"{head_col}{head}{NC}")
    if fixed:
        lines.append(f"{CYAN}{I_HEAL}  repaired: {', '.join(t for t, _ in fixed)}{NC}")
    if skipped:
        lines.append(f"{GRAY}{I_SKIP}  {len(skipped)} skipped (" + ("not selected with --only" if args.only else f"not in profile '{args.profile}'") + f"){NC}")
    for r in bad:
        lines.append(f"{RED}{I_FAIL}{NC} {r['tool']}: {clip(r['note'] or r['status'], w - 20)}")
    lines.append(f"{GRAY}time {elapsed}" + (f"   log {INSTALL_LOG}" if INSTALL_LOG else "") + NC)
    box(lines, head_col)
    if final and not args.check and not args.uninstall and not args.prune and not DRY_RUN:
        _out(f"  {GRAY}{I_ARROW} PATH changes need a new shell:  exec $SHELL -l{NC}")
    if bad:
        _out(f"  {GRAY}{I_ARROW} Re-run the same command to retry only what is missing/broken.{NC}")
    _out("")


def _on_uncaught(exc_type, exc, tb):
    if issubclass(exc_type, KeyboardInterrupt):
        _out("")
        err("Interrupted by user (Ctrl-C).")
        warn("If apt/dpkg was interrupted: sudo dpkg --configure -a && sudo apt-get -f install")
        log("Re-run the same command: finished tools are detected and skipped.")
        try:
            print_summary(final=False)
        except Exception:
            pass
        sys.exit(130)
    traceback.print_exception(exc_type, exc, tb)
    _flog("UNCAUGHT " + "".join(traceback.format_exception(exc_type, exc, tb)))
    try:
        print_summary(final=False)
    except Exception:
        pass
    sys.exit(2)


sys.excepthook = _on_uncaught


def banner():
    if args.json:
        return
    bits1 = f"{ENV_INFO.get('mode', '')} {I_DOT} profile {ENV_INFO.get('profile', '')} {I_DOT} {ENV_INFO.get('os', '')}/{ENV_INFO.get('arch', '')}"
    bits2 = f"user {ENV_INFO.get('user', '')} {I_DOT} pkg {ENV_INFO.get('pkg_manager') or '-'}" + (f" {I_DOT} workspace {ENV_INFO.get('workspace')}" if not args.check else "")
    _out("")
    box([f"{BOLD}VAPT Toolkit Bootstrapper{NC}  {GRAY}v{VERSION}{NC}", f"{GRAY}{bits1}{NC}", f"{GRAY}{bits2}{NC}"], CYAN)


HELP_TEXT = """\
{B}VAPT Toolkit Bootstrapper{N} {G}v{ver}{N}
Install, verify and repair a web-pentest toolset on Linux / macOS.

{C}USAGE{N}
  python3 {prog} [options]

{C}WHAT IT DOES (default run){N}
  {G}{ok}{N} installs every tool of the profile (Go tools, apt/brew packages, source builds, python tools)
  {G}{ok}{N} skips tools that are already installed {B}and healthy{N} (each is started once to prove it)
  {G}{ok}{N} removes + reinstalls tools that are installed but broken
  {G}{ok}{N} safe to Ctrl-C and re-run: it resumes where it stopped

{C}MODES{N}
  {B}--check{N}              read-only audit: what is installed / missing / broken / outdated (changes nothing)
  {B}--dry-run{N}            print the commands that would run, execute nothing
  {B}--list{N}               show the tool catalog and which profiles contain each tool
  {B}--repair{N}             quick fix for key tools only: naabu, arjun, subfinder, assetfinder, uro,
                       secretfinder launcher, gf patterns  (a normal run heals everything)
  {B}--uninstall{N} a,b,c    remove the named tools (binary + venv + source)
  {B}--prune{N}              delete stale repos/venvs that are not in the catalog

{C}SELECTION{N}
  {B}--profile{N} lite|recon|bugbro|full
                       lite = 5 core tools, recon = recon set, bugbro = exactly what Bugbro uses,
                       full = everything (default)
  {B}--tui{N}                interactive checklist to pick individual tools
  {B}--only{N} a,b,c         install/verify just these tools (names as shown by --list)
  {B}--tools-dir{N} DIR      workspace for sources/venvs (default: ~/tools)
  {B}--bin-dir{N} DIR        where commands are installed (default: /usr/local/bin, on macOS: Homebrew's bin;
                       use e.g. ~/.local/bin to install without sudo)
  {B}--no-system-packages{N} never run apt/brew/dnf...: only Go/pip/source/binary tools
  {B}--upgrade-system{N}     also upgrade the whole OS first (apt-get upgrade). Off by default, so a
                       re-run never upgrades your system. (Arch always runs pacman -Syu, because
                       Arch does not support installing packages without a full upgrade.)

{C}BEHAVIOUR / OUTPUT{N}
  {B}-y, --yes{N}            non-interactive (accept defaults)
  {B}--no-verify{N}          skip the start-up health probe of installed tools (faster re-run)
  {B}-v, --verbose{N}        stream the raw output of every command (default: clean live status)
  {B}--json{N}               machine-readable result only (no decoration)
  {B}--no-color{N}           plain output (also honours NO_COLOR)
  {B}-h, --help{N}           this screen

{C}EXAMPLES{N}
  python3 {prog} --yes                       {G}# full install, no questions{N}
  python3 {prog} --check                     {G}# audit (nothing is changed){N}
  python3 {prog} --profile lite --yes        {G}# 5 core tools only{N}
  python3 {prog} --uninstall nuclei,dalfox   {G}# remove two tools{N}
  python3 {prog} --yes -v 2>&1 | tee run.log {G}# raw output + keep a copy{N}

{C}ENVIRONMENT{N}
  PIN_<tool>=vX.Y.Z   pin one Go tool        PINS_FILE=pins.json   pin many (JSON {{"nuclei": "v3.4.0"}})
  AQUATONE_VER / RUSTSCAN_VER / FINDOMAIN_VER   pin special binaries

{C}EXIT CODES{N}
  0 all good   1 something failed/broken/missing   2 fatal (sudo, bad args)   3 no network   130 Ctrl-C

{C}FILES{N}
  {log}   full log of every command (the screen shows only a clean summary)
"""


def print_help():
    print(HELP_TEXT.format(B=_c("1"), N=_c("0"), G=_c("90"), C=_c("1;36"), ok=I_OK, ver=VERSION,
                           prog=Path(sys.argv[0]).name, log=DEFAULT_LOG_NOTE))


if args.help:
    print_help()
    sys.exit(0)


# ---------- OS / PATH / USER ----------
if platform.system().lower().startswith("win"):
    err("This installer targets Linux/macOS. Use WSL or a Unix shell.")
    sys.exit(2)

OS = platform.system().lower()
ARCH_RAW = platform.machine().lower()
if ARCH_RAW in ("x86_64", "amd64"):
    ARCH = "amd64"
elif ARCH_RAW in ("arm64", "aarch64"):
    ARCH = "arm64"
else:
    ARCH = ARCH_RAW
    warn(f"Unknown arch '{ARCH_RAW}', proceeding anyway.")

SUDO_USER = os.environ.get("SUDO_USER")
if SUDO_USER and SUDO_USER != "root":
    USER_NAME = SUDO_USER
    try:
        import pwd
        USER_HOME = pwd.getpwnam(SUDO_USER).pw_dir
    except Exception:
        USER_HOME = str(Path(f"~{SUDO_USER}").expanduser())
else:
    USER_NAME = getpass.getuser()
    USER_HOME = str(Path("~").expanduser())


IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
if platform.system().lower() == "darwin":
    if IS_ROOT and shutil.which("brew"):
        sys.stderr.write("\n  \033[1;31m✘ Homebrew refuses to run as root.\033[0m  Run this script as your normal user (without sudo);\n"
                         "    it asks for your password itself only if a protected folder needs it.\n\n")
        sys.exit(2)
# When already root (e.g. fresh VM/container) sudo may not even be installed.
SUDO = [] if IS_ROOT else ["sudo"]


def rebuild_path():
    extra = ([globals()["BIN_DIR"]] if "BIN_DIR" in globals() else []) + [
        "/usr/local/bin", "/usr/bin", "/bin", "/sbin",
        "/usr/local/go/bin",
        "/opt/homebrew/bin", "/opt/homebrew/sbin",
        f"{USER_HOME}/.local/bin", f"{USER_HOME}/go/bin", f"{USER_HOME}/.cargo/bin", "/snap/bin",
    ]
    existing = os.environ.get("PATH", "")
    parts = []
    seen = set()
    for p in extra + existing.split(os.pathsep):
        if p and p not in seen:
            parts.append(p)
            seen.add(p)
    os.environ["PATH"] = os.pathsep.join(parts)
    return extra


EXTRA_PATHS = rebuild_path()

BIN_DIR = "/usr/local/bin"
GF_DIR = str(Path(USER_HOME) / ".gf")

rebuild_path()
HAVE_BREW = 1 if shutil.which("brew") else 0
HAVE_APT = 1 if shutil.which("apt-get") else 0
HAVE_DNF = 1 if shutil.which("dnf") else 0
HAVE_PAC = 1 if shutil.which("pacman") else 0
HAVE_APK = 1 if shutil.which("apk") else 0
HAVE_ZYP = 1 if shutil.which("zypper") else 0

PKG_MGR = None
if OS == "darwin" and HAVE_BREW:
    PKG_MGR = "brew"
    # Homebrew's bin dir is user-writable and already on PATH (Apple Silicon: /opt/homebrew/bin) -> no sudo needed
    _prefix = ""
    try:
        _prefix = subprocess.run(["brew", "--prefix"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=30).stdout.strip()
    except Exception:
        _prefix = ""
    if _prefix and Path(_prefix, "bin").is_dir():
        BIN_DIR = str(Path(_prefix) / "bin")
    # quiet, non-destructive brew behaviour: never auto-upgrade other formulae behind the user's back
    os.environ.setdefault("HOMEBREW_NO_AUTO_UPDATE", "1")
    os.environ.setdefault("HOMEBREW_NO_INSTALL_UPGRADE", "1")
    os.environ.setdefault("HOMEBREW_NO_ENV_HINTS", "1")
elif OS == "linux":
    if HAVE_APT:
        PKG_MGR = "apt"
    elif HAVE_DNF:
        PKG_MGR = "dnf"
    elif HAVE_PAC:
        PKG_MGR = "pacman"
    elif HAVE_APK:
        PKG_MGR = "apk"
    elif HAVE_ZYP:
        PKG_MGR = "zypper"


if args.bin_dir:
    BIN_DIR = str(Path(args.bin_dir.replace("~", USER_HOME, 1) if args.bin_dir.startswith("~") else args.bin_dir).resolve())
    if not DRY_RUN:
        try:
            Path(BIN_DIR).mkdir(parents=True, exist_ok=True)
        except OSError:
            pass

# sudo is used for BIN_DIR writes only when the directory is not writable by this user
rebuild_path()
BIN_SUDO = [] if (IS_ROOT or (Path(BIN_DIR).is_dir() and os.access(BIN_DIR, os.W_OK))) else ["sudo"]


def run(cmd, check=False, capture=False, timeout=None, env=None, cwd=None, show_fail=True, interactive=False) -> Tuple[int, str]:
    """Run a command.
    capture=True      -> returns (rc, full output), nothing is printed
    default           -> output goes to the install log; the screen shows a live status line (or raw output with -v);
                         a failing command prints a compact 'last output' box with a hint.
    interactive=True  -> child keeps the terminal (e.g. sudo password prompt)."""
    if isinstance(cmd, (list, tuple)):
        shell = False
        executable = None
        cmd = [str(c) for c in cmd]
        shown = " ".join(cmd)
    else:
        shell = True
        executable = "/bin/bash"
        shown = cmd
    if DRY_RUN:
        _out(f"  {GRAY}{I_DOT} would run: {clip(shown, term_width() - 18)}{NC}")
        _flog(f"[dry-run] {shown}")
        return 0, ""
    _flog(f"$ {shown}")
    label = describe(shown)
    try:
        if interactive:
            return subprocess.run(cmd, shell=shell, executable=executable, cwd=cwd, env=env).returncode, ""
        if capture:
            p = subprocess.run(
                cmd, shell=shell, executable=executable, check=check, cwd=cwd,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, env=env,
                text=True, errors="replace", stdin=subprocess.DEVNULL, start_new_session=True,
            )
            return p.returncode, p.stdout or ""
        proc = subprocess.Popen(
            cmd, shell=shell, executable=executable, cwd=cwd, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", bufsize=1,
        )
        t0 = time.time()
        timed_out = []
        timer = None
        if timeout:
            def _kill():
                timed_out.append(1)
                try:
                    proc.kill()
                except Exception:
                    pass
            timer = threading.Timer(timeout, _kill)
            timer.start()
        spin = Spinner(label)
        spin.start()
        if not IS_TTY and not args.verbose and not args.json and is_long_step(label):
            _out(f"  {GRAY}{I_ARROW} {label}{NC}")      # plain log mode: one line per recognised long step
        tail = []
        try:
            for line in proc.stdout:
                if args.verbose and not args.json:
                    sys.stdout.write(f"    {GRAY}{BOX['v']}{NC} {line}")
                _flog(line)
                spin.update(line)
                tail.append(line)
                if len(tail) > 40:
                    tail.pop(0)
            proc.wait()
        except KeyboardInterrupt:
            try:
                proc.terminate()
            except Exception:
                pass
            raise
        finally:
            spin.stop()
            if timer:
                timer.cancel()
        took = time.time() - t0
        if not IS_TTY and not args.verbose and not args.json and took >= 10 and is_long_step(label):
            _out(f"    {GRAY}{label} took {fmt_dur(took)}{NC}")
        if timed_out:
            warn(f"timeout after {timeout}s: {label}")
            return 124, "".join(tail)
        if proc.returncode != 0 and show_fail:
            show_failure(label, proc.returncode, tail)
        return proc.returncode, "".join(tail)
    except subprocess.TimeoutExpired:
        return 124, ""
    except subprocess.CalledProcessError as e:
        return e.returncode, (e.output or "") if capture else ""
    except FileNotFoundError:
        return 127, ""
    except OSError as e:  # Exec format error, permission denied, text file busy ...
        _flog(f"OSError running {shown}: {e}")
        return 126, str(e)


def retry_run(cmd, attempts=3, delay=4, **kw) -> Tuple[int, str]:
    """Retry flaky network commands with backoff (only the last failure prints the error box)."""
    rc, out = 1, ""
    for i in range(1, attempts + 1):
        rc, out = run(cmd, show_fail=(i == attempts and kw.get("show_fail", True)), **{k: v for k, v in kw.items() if k != "show_fail"})
        if rc == 0:
            return rc, out
        if i < attempts:
            warn(f"attempt {i}/{attempts} failed (exit {rc}); retrying in {delay * i}s")
            time.sleep(delay * i)
    return rc, out


# tools dir prompt
if args.tools_dir:
    TOOLS_DIR = args.tools_dir.replace("~", USER_HOME, 1) if args.tools_dir.startswith("~") else args.tools_dir
elif args.dry_run:
    TOOLS_DIR = tempfile.mkdtemp(prefix="vapt_dryrun_")      # scratch workspace: nothing of yours is touched
elif args.check or args.yes or args.list or args.uninstall or args.prune or args.repair or args.json or not sys.stdin.isatty():
    TOOLS_DIR = str(Path(USER_HOME) / "tools")
else:
    default = str(Path(USER_HOME) / "tools")
    print(f"\n{BOLD}{BLUE}Install tools in default path ({default})? [y/N]: {NC}", end="") if not args.json else None
    choice = (sys.stdin.readline() or "").strip().lower()
    if choice == "y":
        TOOLS_DIR = default
    else:
        print(f"{BOLD}{BLUE}Enter custom path to install tools: {NC}", end="") if not args.json else None
        custom = (sys.stdin.readline() or "").strip()
        TOOLS_DIR = (str(Path(USER_HOME) / custom[1:]) if custom.startswith("~") else (custom or default))


def cpu_count():
    try:
        return os.cpu_count() or 2
    except Exception:
        return 2


def ensure_dir(p: Path):
    if DRY_RUN and not str(p).startswith(str(TOOLS_DIR)):
        return          # a dry run never creates anything outside its scratch workspace
    p.mkdir(parents=True, exist_ok=True)


READ_ONLY = bool(args.check or args.uninstall or args.prune)

if not args.check:
    ensure_dir(Path(TOOLS_DIR))
    ensure_dir(Path(GF_DIR))
    try:
        INSTALL_LOG = str(Path(TOOLS_DIR) / "install.log")
        _LOGFH = open(INSTALL_LOG, "a", encoding="utf-8")
        _flog(f"##### run start: {' '.join(sys.argv)} (user={USER_NAME}, arch={ARCH})")
    except Exception:
        INSTALL_LOG = None

# ---------- smarter binary resolution ----------
ALIASES = {
    "ripgrep": ["rg"],
    "secretfinder": ["secretfinder"],
}


COMMON_DIRS = [
    "/usr/local/bin", "/usr/bin", "/bin", "/sbin",
    "/opt/homebrew/bin", "/opt/homebrew/sbin",
    str(Path(USER_HOME) / ".local/bin"),
    str(Path(USER_HOME) / "go/bin"),
    str(Path(USER_HOME) / ".cargo/bin"),
    "/usr/local/go/bin",
    "/snap/bin",
]


def secretfinder_repo_path() -> Path:
    return Path(TOOLS_DIR) / "SecretFinder" / "SecretFinder.py"


def which_plus(name: str) -> Optional[str]:
    if name.lower() == "secretfinder":
        sf = secretfinder_repo_path()
        p = shutil.which("secretfinder")
        if p:
            return p
        if sf.exists():
            return str(sf)
    p = shutil.which(name)
    if p:
        return p
    for alt in ALIASES.get(name, []):
        p = shutil.which(alt)
        if p:
            return p
    candidates = [name] + ALIASES.get(name, [])
    for d in COMMON_DIRS:
        for c in candidates:
            full = Path(d) / c
            if full.exists() and os.access(full, os.X_OK):
                return str(full)
    if name.lower() == "secretfinder" and secretfinder_repo_path().exists():
        return str(secretfinder_repo_path())
    return None


def path_or_dash(name: str) -> str:
    return which_plus(name) or "-"


_VER_RE = re.compile(r"v?\d+\.\d+(\.\d+)?")
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_BLOCKED_VERSION_PROBE = {"secretfinder", "xlsninja", "loxs"}  # interactive / no safe version flag


def get_version(cmd: str) -> str:
    """Best-effort version number (e.g. '2.7.0'). Returns '-' unless a line clearly states a version."""
    p = which_plus(cmd)
    if not p or DRY_RUN or cmd.lower() in _BLOCKED_VERSION_PROBE:
        return "-"
    for flag in ("--version", "-version", "version"):
        rc, out = run([p, flag], capture=True, timeout=4)
        if not out:
            continue
        for line in out.splitlines():
            line = _ANSI_RE.sub("", line).strip()
            if not line or len(line) > 80 or not re.match(r"[A-Za-z0-9\[]", line):
                continue
            low = line.lower()
            if "usage" in low or low.startswith("warning"):
                continue
            m = _VER_RE.search(line)
            if m and (re.search(r"version|\bv\d", low) or re.match(r"^[\w.+-]+[ /]v?\d+\.\d", line) or re.match(r"^v?\d+\.\d", line)):
                return m.group(0).lstrip("v")
    return "-"


ENV_INFO.update({
    "user": USER_NAME,
    "home": USER_HOME,
    "os": OS,
    "arch": ARCH,
    "pkg_manager": PKG_MGR,
    "mode": ("check" if args.check else "uninstall" if args.uninstall else "prune" if args.prune else "repair" if args.repair
             else "dry-run" if args.dry_run else "install"),
    "bin_dir": BIN_DIR,
    "gf_dir": GF_DIR,
    "workspace": TOOLS_DIR,
    "profile": args.profile,
})

# ---------- headers ----------
# ---------- pins & catalogs ----------
AQUATONE_VER = os.environ.get("AQUATONE_VER", "1.7.0")
RUSTSCAN_VER = os.environ.get("RUSTSCAN_VER", "2.2.3")
FINDOMAIN_VER = os.environ.get("FINDOMAIN_VER", "latest")


def _load_pins():
    """Optional reproducibility: pins.json next to the script, e.g. {"nuclei": "v3.4.0", "httpx": "v1.6.9"}"""
    path = os.environ.get("PINS_FILE") or str(Path(__file__).resolve().with_name("pins.json"))
    try:
        data = json.loads(Path(path).read_text())
        return {str(k): str(v) for k, v in data.items()}
    except Exception:
        return {}


PINS = _load_pins()


def pin(name, default="latest"):
    return os.environ.get(f"PIN_{name}", PINS.get(name, default))


GO_TOOLS = [
    ("naabu", f"github.com/projectdiscovery/naabu/v2/cmd/naabu@{pin('naabu')}"),
    ("unew", f"github.com/rix4uni/unew@{pin('unew')}"),
    ("httprobe", f"github.com/tomnomnom/httprobe@{pin('httprobe')}"),
    ("xsschecker", f"github.com/rix4uni/xsschecker@{pin('xsschecker')}"),
    ("qsreplace", f"github.com/tomnomnom/qsreplace@{pin('qsreplace')}"),
    # dalfox and getJS moved to /v2 module paths: without "/v2" Go installs the 2020-2022 v1 line.
    ("dalfox", f"github.com/hahwul/dalfox/v2@{pin('dalfox')}"),
    ("Gxss", f"github.com/KathanP19/Gxss@{pin('Gxss')}"),
    ("katana", f"github.com/projectdiscovery/katana/cmd/katana@{pin('katana')}"),
    ("waybackurls", f"github.com/tomnomnom/waybackurls@{pin('waybackurls')}"),
    ("bxss", f"github.com/ethicalhackingplayground/bxss/v2/cmd/bxss@{pin('bxss')}"),
    ("freq", f"github.com/takshal/freq@{pin('freq')}"),
    ("hakrawler", f"github.com/hakluke/hakrawler@{pin('hakrawler')}"),
    ("gauplus", f"github.com/bp0lr/gauplus@{pin('gauplus')}"),
    ("assetfinder", f"github.com/tomnomnom/assetfinder@{pin('assetfinder')}"),
    ("gf", f"github.com/tomnomnom/gf@{pin('gf')}"),
    ("httpx", f"github.com/projectdiscovery/httpx/cmd/httpx@{pin('httpx')}"),
    ("urlprobe", "github.com/1ndianl33t/urlprobe@latest"),
    ("go-dork", f"github.com/dwisiswant0/go-dork@{pin('go_dork')}"),
    ("nuclei", f"github.com/projectdiscovery/nuclei/v3/cmd/nuclei@{pin('nuclei')}"),
    ("subjack", f"github.com/haccer/subjack@{pin('subjack')}"),
    ("subjs", f"github.com/lc/subjs@{pin('subjs')}"),
    ("getJS", f"github.com/003random/getJS/v2@{pin('getJS')}"),
    ("puredns", f"github.com/d3mondev/puredns/v2@{pin('puredns')}"),
    ("kxss", f"github.com/Emoe/kxss@{pin('kxss')}"),
]

BASE_NATIVE = ["amass", "masscan", "feroxbuster", "gobuster", "nmap", "jq", "ripgrep", "curl", "subfinder"]
NATIVE_PKGS = BASE_NATIVE + (["arjun"] if PKG_MGR in ("apt", "brew") else [])
WORKSPACE_TOOLS = ["urldedupe", "duplicut"]

PY_REPOS = [
    ("https://github.com/nischalbijukchhe/lostools.git", "lostools", "xlsNinja.py", "xlsninja"),
    ("https://github.com/coffinxp/loxs.git", "loxs", "loxs.py", "loxs"),
    ("https://github.com/m4ll0k/SecretFinder.git", "SecretFinder", "SecretFinder.py", "secretfinder"),
    ("https://github.com/GerbenJavado/LinkFinder.git", "LinkFinder", "linkfinder.py", "linkfinder"),
    ("https://github.com/s0md3v/Corsy.git", "Corsy", "corsy.py", "corsy"),
    ("https://github.com/xnl-h4ck3r/waymore.git", "waymore", "waymore", "waymore"),
    ("https://github.com/devanshbatham/ParamSpider.git", "ParamSpider", "paramspider", "paramspider"),
    ("https://github.com/ticarpi/jwt_tool.git", "jwt_tool", "jwt_tool.py", "jwt_tool"),
]

PY_PIPX = [("sqlmap", "sqlmap"), ("uro", "uro")]

# Command name installed in BIN_DIR for each repo (others keep the entry script's file name)
PY_BIN = {
    "lostools": "xlsninja",
    "loxs": "loxs",
    "SecretFinder": "secretfinder",
    "waymore": "waymore",
    "ParamSpider": "paramspider",
}
# Repos that are real pip packages (setup.py/pyproject): repo dir -> console_script name
PY_PIP = {"waymore": "waymore", "ParamSpider": "paramspider"}


def py_bin_name(dirname: str, script: str) -> str:
    return PY_BIN.get(dirname, Path(script).name)

PROFILES = {
    "lite": {"httpx", "waybackurls", "assetfinder", "jq", "ripgrep"},
    "recon": {"httpx", "katana", "naabu", "waybackurls", "gauplus", "assetfinder", "nmap", "jq", "ripgrep", "curl", "subjs", "getJS", "puredns", "kxss"},
    # Exactly the tools Bugbro's 14 steps call (bugbro.py STEP_TOOLS), nothing extra.
    "bugbro": {"nmap", "subfinder", "findomain", "assetfinder", "httpx", "httprobe", "puredns", "aquatone",
               "naabu", "rustscan", "feroxbuster", "waybackurls", "gauplus", "hakrawler", "arjun", "katana",
               "ParamSpider", "waymore", "subjs", "getJS", "LinkFinder", "gf", "uro", "kxss", "dalfox", "Corsy",
               "sqlmap", "SecretFinder", "secretfinder", "nuclei", "subjack", "jwt_tool.py", "jq", "curl"},
    "full": {name for name, _ in GO_TOOLS}
            | set(NATIVE_PKGS)
            | {"findomain", "aquatone", "rustscan", "urldedupe", "duplicut", "xlsninja", "loxs", "SecretFinder", "secretfinder", "gf", "sqlmap", "uro", "LinkFinder", "Corsy", "waymore", "ParamSpider", "jwt_tool.py"},
}


# ---------- catalog helpers (categories, selection, --list) ----------
CATEGORY_MAP = {}
for _n, _ in GO_TOOLS:
    CATEGORY_MAP[_n] = "Go tools"
for _n in NATIVE_PKGS:
    CATEGORY_MAP[_n] = "System packages"
for _n in WORKSPACE_TOOLS:
    CATEGORY_MAP[_n] = "Source builds"
for _, _d, _sc, _v in PY_REPOS:
    CATEGORY_MAP[py_bin_name(_d, _sc)] = "Python tools"
for _, _b in PY_PIPX:
    CATEGORY_MAP[_b] = "Python tools"
for _n in ("findomain", "aquatone", "rustscan"):
    CATEGORY_MAP[_n] = "Extra binaries"

# alternative names under which a tool may appear in PROFILES (python repos: dir / venv name)
ALT_NAMES = {py_bin_name(_d, _sc): (_d, _v) for _, _d, _sc, _v in PY_REPOS}
CAT_ORDER = ["Go tools", "System packages", "Source builds", "Python tools", "Extra binaries"]


def catalog_entries():
    """[(name, category)] in display order, one entry per tool."""
    seen, out = set(), []
    for cat in CAT_ORDER:
        for n, c in CATEGORY_MAP.items():
            if c == cat and n not in seen:
                seen.add(n)
                out.append((n, c))
    return out


def in_set(name: str, names) -> bool:
    return name in names or any(a in names for a in ALT_NAMES.get(name, ()))


def show_list():
    _out("")
    box([f"{BOLD}Tool catalog{NC}  {GRAY}{len(catalog_entries())} tools{NC}", f"{GRAY}{I_OK} = in that profile   (installed column = quick presence check){NC}"], CYAN)
    last = None
    for name, cat in catalog_entries():
        if cat != last:
            _out(f"\n  {BOLD}{cat}{NC}      {GRAY}{'lite':<6}{'recon':<7}{'bugbro':<8}{'full':<6}installed{NC}")
            last = cat
        pad = {"lite": 6, "recon": 7, "bugbro": 8, "full": 6}
        marks = "".join(f"{(GREEN + I_OK + NC) if in_set(name, PROFILES[pr]) else GRAY + I_DOT + NC}{' ' * pad[pr]}" for pr in ("lite", "recon", "bugbro", "full"))
        inst = which_plus(name)
        _out(f"   {name:<16} {marks}{(GREEN + I_OK + ' ' + NC + GRAY + inst + NC) if inst else GRAY + 'not installed' + NC}")
    _out("")


if args.list:
    show_list()
    sys.exit(0)

banner()

# ---------- command wrappers ----------
def mark_command_failure(subject: str, rc: int, out: str = ""):
    warn(f"{subject} failed {GRAY}(exit {rc}){NC}")
    return False


def run_checked(cmd, subject: str, cwd=None, capture=False, env=None, timeout=None, retries=1) -> Tuple[bool, str]:
    if retries > 1:
        rc, out = retry_run(cmd, attempts=retries, cwd=cwd, capture=capture, env=env, timeout=timeout)
    else:
        rc, out = run(cmd, cwd=cwd, capture=capture, env=env, timeout=timeout)
    if rc != 0:
        mark_command_failure(subject, rc, out)
        return False, out
    return True, out


def shell_export_prefix() -> str:
    return 'export GOPATH="$HOME/go"; export GOBIN="$HOME/go/bin"; '


# ---------- base deps ----------
def install_base_deps():
    success = True
    if PKG_MGR == "apt":
        os.environ["DEBIAN_FRONTEND"] = "noninteractive"
        success &= run_checked([*SUDO, "apt-get", "update", "-y"], "apt update")[0]
        # A re-run must never upgrade the whole OS behind the user's back: opt in with --upgrade-system.
        if args.upgrade_system:
            success &= run_checked([*SUDO, "apt-get", "upgrade", "-y"], "apt upgrade")[0]
        success &= run_checked([*SUDO, "dpkg", "--configure", "-a"], "dpkg configure")[0]
        success &= run_checked([
            *SUDO, "apt-get", "install", "-y",
            "zip", "unzip", "wget", "curl", "git", "ca-certificates", "build-essential", "cmake",
            "python3", "python3-pip", "python3-venv", "pkg-config", "jq", "ripgrep"
        ], "apt install base packages")[0]
    elif PKG_MGR == "brew":
        success &= run_checked(["brew", "update"], "brew update")[0]
        success &= run_checked([
            "brew", "install", "coreutils", "findutils", "wget", "curl", "git", "cmake",
            "pkgconf", "gnu-sed", "jq", "ripgrep", "gawk"
        ], "brew install base packages")[0]
    elif PKG_MGR == "dnf":
        success &= run_checked([*SUDO, "dnf", "groupinstall", "-y", "Development Tools"], "dnf groupinstall Development Tools")[0]
        success &= run_checked([
            *SUDO, "dnf", "install", "-y", "zip", "unzip", "wget", "curl", "git", "cmake",
            "python3", "python3-pip", "python3-virtualenv", "pkgconf-pkg-config", "jq", "ripgrep"
        ], "dnf install base packages")[0]
    elif PKG_MGR == "pacman":
        # Arch does not support partial upgrades (installing after -Sy without -u can break the
        # system), so a full sync + upgrade before installing is the correct and only safe order.
        success &= run_checked([*SUDO, "pacman", "-Syu", "--noconfirm"], "pacman full upgrade")[0]
        success &= run_checked([
            *SUDO, "pacman", "-S", "--needed", "--noconfirm", "base-devel", "zip", "unzip", "wget", "curl",
            "git", "cmake", "python", "python-pip", "pkgconf", "jq", "ripgrep"
        ], "pacman install base packages")[0]
    elif PKG_MGR == "apk":
        success &= run_checked([
            *SUDO, "apk", "add", "--no-cache", "build-base", "zip", "unzip", "wget", "curl",
            "git", "cmake", "python3", "py3-pip", "py3-virtualenv", "pkgconf", "jq", "ripgrep"
        ], "apk install base packages")[0]
    elif PKG_MGR == "zypper":
        success &= run_checked([
            *SUDO, "zypper", "--non-interactive", "install", "-y", "zip", "unzip", "wget", "curl", "git",
            "cmake", "python3", "python3-pip", "python3-virtualenv", "pkgconf", "gcc", "gcc-c++",
            "make", "jq", "ripgrep"
        ], "zypper install base packages")[0]
    else:
        if OS == "darwin":
            err("Homebrew not found. Install it first (https://brew.sh), open a new terminal, then re-run.")
        else:
            warn("No supported package manager detected; ensure core dependencies are installed.")
        return False
    if success:
        ok(f"Base packages ready ({PKG_MGR})")
    else:
        warn("Some base dependency commands failed.")
    return success


if not READ_ONLY:
    title("System packages")
    if not DRY_RUN and not IS_ROOT and (PKG_MGR != "brew" or BIN_SUDO):
        if not shutil.which("sudo"):
            err("sudo not found and you are not root. Run as root or install sudo.")
            sys.exit(2)
        rc_n, _ = run(["sudo", "-n", "true"], capture=True)
        if rc_n != 0:
            if sys.stdin.isatty():
                log("sudo password needed once (cached + kept alive during the run)")
                if run(["sudo", "-v"], interactive=True)[0] != 0:
                    err("sudo authentication failed.")
                    sys.exit(2)
            else:
                err("sudo needs a password but no TTY is available. Use passwordless sudo, run as root, or run interactively.")
                sys.exit(2)

        def _sudo_keepalive():
            while True:
                time.sleep(50)
                subprocess.run(["sudo", "-n", "-v"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        threading.Thread(target=_sudo_keepalive, daemon=True).start()
    if not DRY_RUN:
        # Preflight: fail fast with a clear message instead of a wall of apt/go errors
        import socket
        reachable = False
        for host in ("github.com", "proxy.golang.org", "pypi.org"):
            try:
                socket.create_connection((host, 443), timeout=10).close()
                reachable = True
                break
            except OSError:
                continue
        if not reachable:
            err("No internet connectivity (github.com / proxy.golang.org / pypi.org unreachable on :443).")
            err("Check network, DNS, proxy (http_proxy/https_proxy) and VPN, then re-run.")
            sys.exit(3)
        ok("Network reachable")
    if args.no_system_packages:
        log("--no-system-packages: skipping apt/brew/... (Go, git, python3, curl must already exist)")
    else:
        install_base_deps()

# ---------- download helper (must precede Go install) ----------
def robust_fetch(url, outpath, expected_sha256=None, attempts=4, sleep=1.5):
    out = str(outpath)
    if DRY_RUN:
        _out(f"  {GRAY}{I_DOT} would download: {clip(url, term_width() - 22)}{NC}")
        return True
    for i in range(1, attempts + 1):
        fname = Path(url.split("?")[0]).name
        log(f"download {fname if '.' in fname else url.split('/')[2] + ' index'}" + (f"  (attempt {i}/{attempts})" if i > 1 else ""))
        rc, body = run([
            "curl", "-sSL", "--connect-timeout", "20", "--max-time", "900",
            "-o", out, "-w", "%{http_code}", url,
        ], capture=True)
        code = (body or "").strip()[-3:]
        if rc == 0 and code.startswith("2"):
            h = hashlib.sha256(Path(out).read_bytes()).hexdigest() if not DRY_RUN else ""
            if h:
                _flog(f"sha256 {h}  {Path(out).name}")
            if expected_sha256 and h and h.lower() != expected_sha256.lower():
                warn(f"SHA256 mismatch for {Path(out).name}; retrying")
                try:
                    Path(out).unlink()
                except Exception:
                    pass
                time.sleep(sleep * i)
                continue
            return True
        if code in ("400", "401", "403", "404", "410"):
            warn(f"HTTP {code} for {url} (not retrying)")
            try:
                Path(out).unlink()
            except Exception:
                pass
            return False
        time.sleep(sleep * i)
    return False


# ---------- Go toolchain ----------
MIN_GO = (1, 24)  # distro Go older than this cannot resolve current tool dependencies


def go_version_tuple():
    p = shutil.which("go")
    if not p:
        return None
    try:   # read-only query: also executed during --dry-run
        out = subprocess.run([p, "version"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=20).stdout
    except Exception:
        out = ""
    m = re.search(r"go(\d+)\.(\d+)", out or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def install_official_go() -> bool:
    """Install the latest stable Go from go.dev into /usr/local/go (sha256 verified)."""
    goarch = {"amd64": "amd64", "arm64": "arm64"}.get(ARCH)
    if OS != "linux" or not goarch:
        return False
    tmp = Path(tempfile.mkdtemp(prefix="go_dl_"))
    try:
        meta = tmp / "dl.json"
        if not robust_fetch("https://go.dev/dl/?mode=json", meta, attempts=3):
            return False
        rel = json.loads(meta.read_text())[0]
        fn = next((f for f in rel["files"] if f["os"] == "linux" and f["arch"] == goarch and f["kind"] == "archive"), None)
        if not fn:
            return False
        tarball = tmp / fn["filename"]
        if not robust_fetch(f"https://go.dev/dl/{fn['filename']}", tarball, expected_sha256=fn["sha256"], attempts=3):
            return False
        if run([*SUDO, "rm", "-rf", "/usr/local/go"])[0] != 0:
            return False
        if run([*SUDO, "tar", "-C", "/usr/local", "-xzf", str(tarball)])[0] != 0:
            return False
        ok(f"Installed official {rel['version']} → /usr/local/go (sha256 verified)")
        return True
    except Exception as e:
        warn(f"official Go install failed: {e}")
        return False
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def ensure_go():
    cur = go_version_tuple()
    if cur and cur >= MIN_GO:
        rc, out = run(["go", "version"], capture=True)
        ok(f"Go present : {out.strip() or 'go'}")
        return True
    if args.check or args.uninstall or args.prune:
        if cur:
            warn(f"Go {cur[0]}.{cur[1]} is older than {MIN_GO[0]}.{MIN_GO[1]} (some tools may fail to build)")
        else:
            warn("Go not found")
        return bool(cur)
    log(f"Go {'%d.%d' % cur if cur else 'missing'}; installing a current toolchain")
    if OS == "linux" and install_official_go():
        rebuild_path()
        if (go_version_tuple() or (0, 0)) >= MIN_GO:
            return True
    # distro package fallback
    if PKG_MGR == "apt":
        ok_now = run_checked([*SUDO, "apt-get", "install", "-y", "golang"], "install golang (apt)", retries=3)[0]
    elif PKG_MGR == "brew":
        ok_now = run_checked(["brew", "install", "go"], "install go (brew)", retries=3)[0]
    elif PKG_MGR == "dnf":
        ok_now = run_checked([*SUDO, "dnf", "install", "-y", "golang"], "install golang (dnf)", retries=3)[0]
    elif PKG_MGR == "pacman":
        ok_now = run_checked([*SUDO, "pacman", "-S", "--noconfirm", "go"], "install go (pacman)", retries=3)[0]
    elif PKG_MGR == "apk":
        ok_now = run_checked([*SUDO, "apk", "add", "--no-cache", "go"], "install go (apk)", retries=3)[0]
    elif PKG_MGR == "zypper":
        ok_now = run_checked([*SUDO, "zypper", "--non-interactive", "install", "-y", "go"], "install go (zypper)", retries=3)[0]
    else:
        err("No package manager to install Go.")
        return False
    rebuild_path()
    if ok_now and shutil.which("go"):
        ok("Go installed (distro package)")
        return True
    err("Go installation failed")
    return False


def append_line_if_missing(profile_file: Path, line: str):
    ensure_dir(profile_file.parent)
    if not profile_file.exists():
        profile_file.write_text("")
    txt = profile_file.read_text()
    if line not in txt:
        with profile_file.open("a") as fh:
            if txt and not txt.endswith("\n"):
                fh.write("\n")
            fh.write(line + "\n")


def setup_go_env():
    if args.check or DRY_RUN:
        return True
    lines = [
        'export GOPATH="$HOME/go"',
        'export GOBIN="$GOPATH/bin"',
        # prepend, so our Go tools win over same-named programs (e.g. the python 'httpx' CLI)
        'export PATH="$GOBIN:/usr/local/go/bin:$HOME/.cargo/bin:$PATH"',
    ]
    candidates = [Path(USER_HOME) / ".bashrc", Path(USER_HOME) / ".zshrc", Path(USER_HOME) / ".profile"]
    for pf in candidates:
        for line in lines:
            append_line_if_missing(pf, line)
    ensure_dir(Path(USER_HOME) / "go" / "bin")
    ok1, _ = run_checked(["bash", "-c", shell_export_prefix() + 'go env -w GOPATH="$GOPATH"'], "persist GOPATH with go env")
    return ok1


def disk_preflight():
    """Warn early when the disk is nearly full: Go's module cache plus the tools need a few GB."""
    need_gb = 1 if (args.only or args.profile == "lite") else 4
    try:
        probe = Path(TOOLS_DIR)
        while not probe.exists() and probe != probe.parent:
            probe = probe.parent
        free_gb = shutil.disk_usage(str(probe)).free / 1e9
    except OSError:
        return
    ENV_INFO["disk_free_gb"] = round(free_gb, 1)
    if free_gb < need_gb:
        warn(f"Only {free_gb:.1f} GB free on the disk of {TOOLS_DIR}; this install needs about {need_gb} GB "
             f"(Go module cache + tools). Free some space if installs fail with 'no space left on device'.")


if not READ_ONLY and not DRY_RUN:
    disk_preflight()

if not READ_ONLY:
    title("Go toolchain")
    if not ensure_go():
        err("Go unavailable; aborting installs.")
        print_summary()
        sys.exit(1)
    if not args.only:          # a targeted --only run never edits shell profiles / Go config
        setup_go_env()
rebuild_path()

# ---------- helpers ----------
def unzip(zipfile):
    return run(["unzip", "-o", zipfile], capture=False)[0] == 0


def sudo_install(src: Path, dest_name: str, bin_dir="/usr/local/bin"):
    dest = Path(bin_dir) / dest_name
    if not src.exists():
        warn(f"Source binary missing: {src}")
        return "-"
    if not Path(bin_dir).is_dir():
        run([*SUDO, "mkdir", "-p", bin_dir])
    rc, _ = run([*(BIN_SUDO if bin_dir == BIN_DIR else SUDO), "install", "-m", "0755", str(src), str(dest)])
    if rc == 0:
        ok_installed(dest_name, str(dest))
        return str(dest)
    warn(f"Failed to install '{dest_name}' to {dest}")
    return "-"


def gopath_dirs():
    roots = []
    rc, out = run(["bash", "-c", "go env GOPATH"], capture=True)
    if rc == 0 and out and out.strip():
        for p in out.strip().split(os.pathsep):
            roots.append(Path(p))
    gp = Path(USER_HOME) / "go"
    if gp not in roots:
        roots.append(gp)
    return roots


def go_find_binary(name: str) -> Optional[str]:
    for root in gopath_dirs():
        cand = root / "bin" / name
        if cand.exists() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def pipx_find_binary(app: str) -> Optional[str]:
    cand = Path(USER_HOME) / ".local" / "bin" / app
    if cand.exists() and os.access(cand, os.X_OK):
        return str(cand)
    px = shutil.which("pipx") or str(Path(USER_HOME) / ".local" / "bin" / "pipx")
    if Path(px).exists():
        rc, out = run([px, "list", "--json"], capture=True)
        if rc == 0 and out:
            try:
                data = json.loads(out)
                venvs = data.get("venvs", {})
                if isinstance(venvs, dict):
                    meta = venvs.get(app)
                    if isinstance(meta, dict):
                        vdir = meta.get("metadata", {}).get("venv_dir") or meta.get("venv_dir")
                        if vdir:
                            b = Path(vdir) / "bin" / app
                            if b.exists() and os.access(b, os.X_OK):
                                return str(b)
            except Exception:
                pass
    base = Path(USER_HOME) / ".local" / "pipx" / "venvs"
    if base.exists():
        for v in base.glob("*/bin"):
            b = v / app
            if b.exists() and os.access(b, os.X_OK):
                return str(b)
    return None


# ---------- health verification + self-healing ----------
# NOTE: a bare "Traceback" is NOT a failure signal: interactive tools (xlsninja, loxs ...) raise EOFError
# when probed with empty stdin. Only dependency/launcher breakage counts as broken.
_FAIL_SIGS = (
    "modulenotfounderror", "no module named", "importerror", "can't open file", "cannot open file",
    "pkg_resources.distributionnotfound",
    "error while loading shared libraries", "bad interpreter", "exec format error",
    "cannot execute binary", "illegal instruction", "segmentation fault", "command not found",
)


IDENTITY = {"httpx": "projectdiscovery"}   # name clashes: the python 'httpx' CLI has the same binary name


def probe_health(name: str) -> Tuple[bool, str]:
    """Does the installed tool actually start? (exists, non-empty, executable, no crash signature)."""
    p = which_plus(name)
    if not p:
        return False, "not found"
    if DRY_RUN or args.no_verify:
        return True, "not probed"
    try:
        real = Path(p).resolve()
        if real.stat().st_size == 0:
            return False, "empty file (0 bytes)"
    except OSError:
        return False, "broken symlink / unreadable"
    if not os.access(p, os.X_OK):
        return False, "not executable"
    # run in a scratch dir: some tools (aquatone ...) create files in the CWD
    with tempfile.TemporaryDirectory(prefix="probe_") as cwd:
        try:
            proc = subprocess.run(
                [p, "-h"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, errors="replace", timeout=10, cwd=cwd, env=dict(os.environ, TERM="xterm"),
                start_new_session=True,     # no controlling TTY: tools that open /dev/tty fail fast instead of hanging
            )
        except subprocess.TimeoutExpired:
            return True, "ok (started, did not exit)"
        except OSError as e:
            return False, f"cannot execute: {e}"
    out = (proc.stdout or "").lower()
    if name in IDENTITY and IDENTITY[name] not in out:
        return False, f"different program with the same name ({p})"
    if proc.returncode in (126, 127):
        first = (proc.stdout or "").strip().splitlines()[:1]
        return False, f"rc={proc.returncode} {first[0][:80] if first else ''}".strip()
    for sig in _FAIL_SIGS:
        if sig in out:
            return False, sig
    return True, "ok"


def _under(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except Exception:
        return False


def safe_rm(path: Path, tree: bool = False):
    """Remove only inside our own locations: BIN_DIR files, ~/go/bin, ~/.local/bin, TOOLS_DIR/*."""
    path = Path(path)
    if not (path.exists() or path.is_symlink()):
        return
    allowed_files = [Path(BIN_DIR), Path(USER_HOME) / "go" / "bin", Path(USER_HOME) / ".local" / "bin"]
    if tree:
        if not _under(path, Path(TOOLS_DIR)) or path.resolve() == Path(TOOLS_DIR).resolve():
            warn(f"refusing to remove {path} (outside workspace)")
            return
        run(["rm", "-rf", str(path)])
        return
    if any(_under(path.parent, r) or path.parent.resolve() == r.resolve() for r in allowed_files) or _under(path, Path(TOOLS_DIR)):
        need_sudo = _under(path.parent, Path(BIN_DIR)) or path.parent.resolve() == Path(BIN_DIR).resolve()
        run(([*BIN_SUDO] if need_sudo else []) + ["rm", "-f", str(path)])
    else:
        warn(f"refusing to remove {path} (not one of our install locations)")


def remove_tool(name: str, path: Optional[str] = None):
    """Remove every artifact of one tool so it can be installed from scratch."""
    pth = Path(path) if path else None
    # Homebrew-managed (symlink into the Cellar): reinstall the formula, never delete by hand
    if pth and PKG_MGR == "brew":
        try:
            if "/Cellar/" in os.path.realpath(pth) or "/Cellar/" in os.path.realpath(Path(BIN_DIR) / name):
                run_checked(["brew", "reinstall", name], f"reinstall {name} (brew)", retries=2)
                return
        except OSError:
            pass
    # distro-managed binaries are re-installed by the package manager, never deleted by hand
    if pth and str(pth).startswith(("/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/")):
        if PKG_MGR == "apt":
            run_checked([*SUDO, "apt-get", "install", "--reinstall", "-y", name], f"reinstall {name} (apt)", retries=2)
        return
    safe_rm(Path(BIN_DIR) / name)
    safe_rm(Path(USER_HOME) / "go" / "bin" / name)
    if pth and pth.parent.resolve() in (Path(BIN_DIR).resolve(), (Path(USER_HOME) / "go" / "bin").resolve(), (Path(USER_HOME) / ".local" / "bin").resolve()):
        safe_rm(pth)
    # python repos: drop the venv (the repo itself is kept; it is re-cloned only if its files are damaged)
    for _, d, script, venv in PY_REPOS:
        if name in (py_bin_name(d, script), d, venv):
            safe_rm(Path(TOOLS_DIR) / ".venvs" / venv, tree=True)
    # pipx apps (+ our fallback venv for them)
    for _, b in PY_PIPX:
        if name == b:
            px = shutil.which("pipx")
            if px:
                run([px, "uninstall", b])
            safe_rm(Path(USER_HOME) / ".local" / "bin" / b)
            safe_rm(Path(TOOLS_DIR) / ".venvs" / b, tree=True)
    # workspace builds: force a clean rebuild
    if name == "urldedupe":
        safe_rm(Path(TOOLS_DIR) / "urldedupe" / "build", tree=True)
    if name == "duplicut":
        safe_rm(Path(TOOLS_DIR) / "duplicut" / "duplicut")


CLASH = {}   # tool name -> path of the unrelated program that shadows it

# Oldest version we still accept. Older installs "start fine" but are a different, outdated tool line
# (e.g. dalfox v1.2 from 2020 lacks flags Bugbro and current docs use), so a normal run upgrades them.
MIN_VERSIONS = {"dalfox": "2.0.0"}
# Tools that print no reliable version: a flag that only the current major version has.
NEW_FLAG = {"getJS": "-threads"}


def _vtuple(v: str) -> Tuple[int, ...]:
    """'v2.13.1' / '2.13.1-dev' -> (2, 13, 1). Non-numeric parts end the tuple."""
    out = []
    for part in re.split(r"[.\-+]", str(v).strip().lstrip("vV")):
        if not part.isdigit():
            break
        out.append(int(part))
    return tuple(out)


def version_problem(installed: str, minimum: Optional[str], pinned: Optional[str]) -> Optional[str]:
    """Why an installed version is not acceptable, or None. Unknown versions ('-') are never flagged."""
    if not installed or installed == "-" or not _vtuple(installed):
        return None
    if pinned and pinned != "latest" and _vtuple(pinned):
        if _vtuple(installed) != _vtuple(pinned):
            return f"version {installed}, but pins ask for {pinned.lstrip('vV')}"
        return None
    if minimum and _vtuple(installed) < _vtuple(minimum):
        return f"version {installed} is older than {minimum}"
    return None


def outdated_reason(name: str) -> Optional[str]:
    """Installed but outdated (or not the pinned version)? Read-only; never changes anything."""
    if DRY_RUN or args.no_verify:
        return None
    p = which_plus(name)
    try:
        if p and "/Cellar/" in os.path.realpath(p):
            # Homebrew keeps its own formulae current (`brew upgrade`), and pins are for Go installs.
            # Replacing a Homebrew-managed binary by hand would write through its symlink into the Cellar.
            return None
    except OSError:
        pass
    pinned = pin(name) if any(n == name for n, _ in GO_TOOLS) else None
    if name in MIN_VERSIONS or (pinned and pinned != "latest"):
        why = version_problem(get_version(name), MIN_VERSIONS.get(name), pinned)
        if why:
            return why
    flag = NEW_FLAG.get(name)
    if flag and (not pinned or pinned == "latest"):
        if p:
            _, out = run([p, "-h"], capture=True, timeout=6)
            if out and flag not in out:
                return f"old version (its help has no {flag} flag)"
    return None


def present_and_healthy(name: str) -> bool:
    """True when `name` is installed AND starts correctly AND is not outdated.
    Installed-but-broken or outdated tools are removed (HEALED list) and False is returned so the caller reinstalls."""
    p = which_plus(name)
    if not p:
        return False
    healthy, why = probe_health(name)
    if healthy:
        old = outdated_reason(name)
        if not old:
            return True
        warn(f"{name}: found at {p} but OUTDATED ({old}) -> upgrading")
        HEALED.append((name, f"outdated: {old}"))
        remove_tool(name, p)
        return False
    if why.startswith("different program"):
        # never delete someone else's program; install ours to ~/go/bin and say so
        warn(f"{name}: {p} is a different program with the same name - keeping it, installing ours next to it")
        CLASH[name] = p
        return False
    warn(f"{name}: found at {p} but BROKEN ({why}) -> removing and reinstalling")
    HEALED.append((name, why))
    remove_tool(name, p)
    return False


# ---------- check mode ----------
def do_check_mode():
    """Read-only audit: present? starts? version?  Nothing is installed, upgraded or removed."""
    title("Audit")
    prof = PROFILES[args.profile]
    if args.only:
        prof = {x.strip() for x in args.only.split(",") if x.strip()}
        for n in list(prof):
            prof.update(ALT_NAMES.get(n, ()))
    entries = catalog_entries()
    TOTAL_TOOLS[0] = sum(1 for n, _ in entries if in_set(n, prof))
    spin = Spinner("auditing")
    spin.start()
    try:
        for name, cat in entries:
            if not in_set(name, prof):
                summary_row(name, "SKIP", note=f"not in profile {args.profile}")
                continue
            spin.label = f"checking {name}"
            p = path_or_dash(name)
            if p == "-":
                summary_row(name, "MISSING", note="not installed")
                continue
            if not args.no_verify:
                healthy, why = probe_health(name)
                if not healthy:
                    summary_row(name, "BROKEN", note=f"{why}  (a normal run reinstalls it)", path=p)
                    continue
                old = outdated_reason(name)
                if old:
                    summary_row(name, "OUTDATED", note=f"{old}  (a normal run upgrades it)", path=p)
                    continue
            ver = get_version(name)
            summary_row(name, "OK", path=p, version=(ver if ver != "-" else None))
    finally:
        spin.stop()
    print_summary(final=False)
    sys.exit(exit_code())


# ---------- uninstall / prune / repair ----------
def uninstall(names):
    title("Uninstall")
    targets = [n.strip() for n in names.split(",") if n.strip()]
    for name in targets:
        removed = False
        p = Path(BIN_DIR) / name
        if p.exists() and run([*BIN_SUDO, "rm", "-f", str(p)])[0] == 0:
            ok(f"Removed binary: {p}")
            removed = True
        gp = Path(USER_HOME) / "go" / "bin" / name
        if gp.exists() and run(["rm", "-f", str(gp)])[0] == 0:
            ok(f"Removed go bin: {gp}")
            removed = True
        if name.lower() == "secretfinder":
            repo = secretfinder_repo_path().parent
            vdir = Path(TOOLS_DIR) / ".venvs" / "secretfinder"
            if vdir.exists() and run(["rm", "-rf", str(vdir)])[0] == 0:
                ok(f"Removed venv: {vdir}")
                removed = True
            if repo.exists() and run(["rm", "-rf", str(repo)])[0] == 0:
                ok(f"Removed repo: {repo}")
                removed = True
        for _, dirname, script, venv in PY_REPOS:
            if py_bin_name(dirname, script) == name or Path(script).name == name or dirname == name:
                vdir = Path(TOOLS_DIR) / ".venvs" / venv
                if vdir.exists() and run(["rm", "-rf", str(vdir)])[0] == 0:
                    ok(f"Removed venv: {vdir}")
                    removed = True
                rdir = Path(TOOLS_DIR) / dirname
                if rdir.exists() and run(["rm", "-rf", str(rdir)])[0] == 0:
                    ok(f"Removed repo: {rdir}")
                    removed = True
        # leftovers outside BIN_DIR: pipx apps (~/.local/bin + pipx venv + our fallback venv), cargo-built binaries
        extra = []
        if name in {b for _, b in PY_PIPX}:
            px = shutil.which("pipx")
            if px and run([px, "uninstall", name], capture=True)[0] == 0:
                extra.append("pipx package")
            for cand in (Path(USER_HOME) / ".local" / "bin" / name,):
                if cand.exists():
                    safe_rm(cand)
                    extra.append(str(cand))
            vdir = Path(TOOLS_DIR) / ".venvs" / name
            if vdir.exists():
                safe_rm(vdir, tree=True)
                extra.append(f"venv {vdir}")
        cargo_bin_file = Path(USER_HOME) / ".cargo" / "bin" / name
        if cargo_bin_file.exists():
            run(["rm", "-f", str(cargo_bin_file)])
            extra.append(str(cargo_bin_file))
        for e in extra:
            ok(f"Removed: {e}")
        removed = removed or bool(extra)
        left = which_plus(name)
        if removed and left:
            warn(f"{name}: still found at {left} (managed by the system package manager?)")
            summary_row(name, "WARN", note=f"removed our copy; still present at {left}")
            continue
        if not removed and left:
            summary_row(name, "NOTFOUND", note=f"not installed by this script ({left}); remove it with your package manager")
            continue
        summary_row(name, "REMOVED" if removed else "NOTFOUND", "removed" if removed else "nothing to remove")
    print_summary()
    sys.exit(0)


def prune():
    title("Prune")
    known = {d for _, d, _, _ in PY_REPOS} | {"urldedupe", "duplicut", "Gf-Patterns"}
    vknown = {v for *_, v in PY_REPOS}
    stale = []
    if Path(TOOLS_DIR).exists():
        for child in Path(TOOLS_DIR).iterdir():
            if child.name == ".venvs":
                for v in child.iterdir():
                    if v.is_dir() and v.name not in vknown:
                        stale.append(v)
                continue
            if child.is_dir() and child.name not in known:
                stale.append(child)
    if not stale:
        ok("Nothing to prune.")
        return
    if not args.yes:
        warn("Will remove the following paths:")
        for s in stale:
            print("  -", s)
        ans = input("Proceed? [y/N]: ").strip().lower()
        if ans != "y":
            warn("Prune aborted.")
            return
    for s in stale:
        if run(["rm", "-rf", str(s)])[0] == 0:
            ok(f"Removed {s}")
        else:
            warn(f"Failed to remove {s}")
    ok("Prune complete.")


def repair():
    title("Repair")
    rebuild_path()
    go_name_to_mod = {name: mod for (name, mod) in GO_TOOLS}

    def fix_go_tool(name: str):
        dest = Path(BIN_DIR) / name
        if dest.exists() and os.access(dest, os.X_OK):
            ok(f"{name}: already linked → {dest}")
            summary_row(name, "OK", path=str(dest))
            return
        src = go_find_binary(name)
        if src:
            sudo_install(Path(src), name, BIN_DIR)
            ok(f"{name}: re-linked from GOPATH → {dest}")
            summary_row(name, "OK", path=str(dest))
            return
        if name == "naabu" and PKG_MGR == "apt":
            run_checked([*SUDO, "apt-get", "update", "-y"], "apt update for naabu repair")
            run_checked([*SUDO, "apt-get", "install", "-y", "libpcap-dev"], "install libpcap-dev for naabu")
        mod = go_name_to_mod.get(name)
        if mod:
            log(f"{name}: not found; attempting go install")
            rc, _ = retry_run(["bash", "-c", shell_export_prefix() + f"go install -v {mod}"])
            if rc == 0:
                src = go_find_binary(name)
                if src:
                    sudo_install(Path(src), name, BIN_DIR)
                    ok(f"{name}: reinstalled and linked → {dest}")
                    summary_row(name, "OK", path=str(dest))
                    return
        warn(f"{name}: repair could not restore")
        summary_row(name, "MISSING", note="not found")

    def fix_apt_pkg(name: str):
        dest = Path(BIN_DIR) / name
        if shutil.which(name) or (dest.exists() and os.access(dest, os.X_OK)):
            ok(f"{name}: present")
            summary_row(name, "OK", path=path_or_dash(name))
            return
        if PKG_MGR == "apt":
            log(f"{name}: installing via apt")
            run_checked([*SUDO, "apt-get", "update", "-y"], f"apt update for {name}")
            if run([*SUDO, "apt-get", "install", "-y", name])[0] == 0 and which_plus(name):
                ok(f"{name}: installed via apt")
                summary_row(name, "OK", path=path_or_dash(name))
                return
        fallback = {
            "subfinder": "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
            "assetfinder": "github.com/tomnomnom/assetfinder@latest",
        }.get(name)
        if fallback:
            log(f"{name}: pkg not available; trying go fallback")
            rc, _ = retry_run(["bash", "-c", shell_export_prefix() + f"go install -v {fallback}"])
            if rc == 0:
                src = go_find_binary(name)
                if src:
                    sudo_install(Path(src), name, BIN_DIR)
                    summary_row(name, "OK", path=path_or_dash(name))
                    return
        warn(f"{name}: not found")
        summary_row(name, "MISSING", note="not found")

    def fix_pipx_app(app: str, pkg: Optional[str] = None):
        dest = Path(BIN_DIR) / app
        if dest.exists() and os.access(dest, os.X_OK):
            ok(f"{app}: already linked → {dest}")
            summary_row(app, "OK", path=str(dest))
            return
        src = pipx_find_binary(app)
        if src:
            sudo_install(Path(src), app, BIN_DIR)
            ok(f"{app}: re-linked from pipx venv → {dest}")
            summary_row(app, "OK", path=str(dest))
            return
        px = shutil.which("pipx") or str(Path(USER_HOME) / ".local" / "bin" / "pipx")
        if pkg and Path(px).exists():
            log(f"{app}: installing via pipx")
            run([px, "ensurepath"])
            rc, _ = run([px, "install", pkg])
            if rc != 0 and app == "uro":
                rc, _ = run([px, "install", "git+https://github.com/s0md3v/uro.git"])
            if rc == 0:
                src = pipx_find_binary(app)
                if src:
                    sudo_install(Path(src), app, BIN_DIR)
                    ok(f"{app}: reinstalled and linked → {dest}")
                    summary_row(app, "OK", path=str(dest))
                    return
        venv_dir = Path(TOOLS_DIR) / ".venvs" / app
        ensure_dir(venv_dir.parent)
        if not run_checked(["python3", "-m", "venv", str(venv_dir)], f"create venv for {app}")[0]:
            summary_row(app, "FAILED", note="venv create failed")
            return
        py = str(venv_dir / "bin" / "python")
        if not run_checked([py, "-m", "pip", "install", "--upgrade", "pip", "setuptools", "wheel"], f"upgrade pip tooling for {app}")[0]:
            summary_row(app, "FAILED", note="pip bootstrap failed")
            return
        if app == "uro":
            if run_checked([py, "-m", "pip", "install", "uro"], "install uro")[0]:
                app_bin = venv_dir / "bin" / "uro"
                if app_bin.exists():
                    sudo_install(app_bin, "uro", BIN_DIR)
                    summary_row("uro", "OK", path=str(Path(BIN_DIR) / "uro"))
                    return
        warn(f"{app}: not found")
        summary_row(app, "MISSING", note="not found")

    fix_go_tool("naabu")
    if PKG_MGR == "apt":
        for n in ("arjun", "subfinder", "assetfinder"):
            fix_apt_pkg(n)
    else:
        for n in ("subfinder", "assetfinder"):
            if not which_plus(n):
                fix_go_tool(n)
            else:
                summary_row(n, "OK", path=path_or_dash(n))

    fix_pipx_app("uro", "uro")

    repo_dir = secretfinder_repo_path()
    vpy = Path(TOOLS_DIR) / ".venvs" / "secretfinder" / "bin" / "python"
    if repo_dir.exists() and vpy.exists():
        launcher = Path(BIN_DIR) / "secretfinder"
        content = f'#!/usr/bin/env bash\n"{vpy}" "{repo_dir}" "$@"\n'
        fd, tmp_name = tempfile.mkstemp(prefix="ln_", suffix=".sh")
        os.close(fd)
        tmpf = Path(tmp_name)
        tmpf.write_text(content)
        run([*BIN_SUDO, "install", "-m", "0755", str(tmpf), str(launcher)])
        try:
            tmpf.unlink()
        except Exception:
            pass
        ok(f"Recreated launcher {launcher}")
        summary_row("secretfinder", "OK", path=str(launcher))

    if not Path(GF_DIR).exists() or not any(Path(GF_DIR).iterdir()):
        gf_repo = Path(TOOLS_DIR, "Gf-Patterns")
        if not gf_repo.exists():
            run_checked(["git", "clone", "https://github.com/1ndianl33t/Gf-Patterns.git", str(gf_repo)], "clone Gf-Patterns")
        ensure_dir(Path(GF_DIR))
        if gf_repo.exists():
            for j in gf_repo.glob("*.json"):
                shutil.copy2(j, GF_DIR)
            ok(f"Restored gf patterns → {GF_DIR}")

    ok("Repair complete.")
    print_summary()
    sys.exit(0)


if args.self_update:
    warn("--self-update is not implemented yet (reserved flag); update by replacing this file.")
if args.check:
    do_check_mode()
if args.uninstall:
    uninstall(args.uninstall)
if args.prune:
    prune()
    print_summary()
    sys.exit(0)
if args.repair:
    repair()

# ---------- pipx ----------
def ensure_pipx():
    if shutil.which("pipx") or (Path(USER_HOME) / ".local" / "bin" / "pipx").exists():
        return True
    # Prefer the distro package: PEP 668 blocks `pip install --user` on Kali/Debian 12+/Ubuntu 23.04+
    pkg_cmds = {
        "apt": [*SUDO, "apt-get", "install", "-y", "pipx"],
        "brew": ["brew", "install", "pipx"],
        "dnf": [*SUDO, "dnf", "install", "-y", "pipx"],
        "pacman": [*SUDO, "pacman", "-S", "--noconfirm", "python-pipx"],
        "zypper": [*SUDO, "zypper", "--non-interactive", "install", "-y", "python3-pipx"],
        "apk": [*SUDO, "apk", "add", "--no-cache", "pipx"],
    }
    cmd = None if args.no_system_packages else pkg_cmds.get(PKG_MGR or "")
    if cmd and run(cmd, show_fail=False)[0] == 0:
        rebuild_path()
        if shutil.which("pipx"):
            return True
    rc, _ = run(["python3", "-m", "pip", "install", "--user", "pipx"], capture=True)
    px = Path(USER_HOME) / ".local" / "bin" / "pipx"
    if rc == 0 and px.exists():
        rebuild_path()
        return True
    return False


if not READ_ONLY:
    title("pipx")
    if ensure_pipx():
        ok("pipx ready")
    else:
        log("pipx not available - using built-in venv mode for pipx apps (same result)")

# ---------- TUI/profile ----------
def curses_selector(all_items, preselected, cats=None):
    try:
        import curses
    except Exception:
        warn("curses not available; TUI disabled.")
        return preselected
    cats = cats or {}
    selected = {name: (name in preselected) for name in all_items}
    order = list(all_items)

    def _draw(stdscr):
        curses.curs_set(0)
        idx, top = 0, 0
        while True:
            h, w = stdscr.getmaxyx()
            body = max(3, h - 4)
            if idx < top:
                top = idx
            if idx >= top + body:
                top = idx - body + 1
            stdscr.erase()
            n_sel = sum(selected.values())
            stdscr.addnstr(0, 0, f" Select tools   {n_sel}/{len(order)} chosen", w - 1, curses.A_BOLD)
            stdscr.addnstr(1, 0, " space toggle   a all/none   enter confirm   q cancel (keep profile)", w - 1, curses.A_DIM)
            for row, name in enumerate(order[top:top + body]):
                i = top + row
                mark = "[x]" if selected[name] else "[ ]"
                attr = curses.A_REVERSE if i == idx else curses.A_NORMAL
                stdscr.addnstr(row + 3, 0, f" {mark} {name:<18} {cats.get(name, '')}", w - 1, attr)
            key = stdscr.getch()
            if key in (curses.KEY_DOWN, ord("j")):
                idx = (idx + 1) % len(order)
            elif key in (curses.KEY_UP, ord("k")):
                idx = (idx - 1) % len(order)
            elif key == ord(" "):
                selected[order[idx]] = not selected[order[idx]]
            elif key == ord("a"):
                val = not all(selected.values())
                for k in selected:
                    selected[k] = val
            elif key in (10, 13):
                return [k for k, v in selected.items() if v]
            elif key in (27, ord("q")):
                return list(preselected)

    return curses.wrapper(_draw)


def apply_profile(go_tools):
    wanted = set(PROFILES[args.profile])
    if args.only:
        known = {n for n, _ in catalog_entries()}
        asked = [x.strip() for x in args.only.split(",") if x.strip()]
        unknown = [x for x in asked if x not in known]
        if unknown:
            err(f"--only: unknown tool(s): {', '.join(unknown)}   (see: --list)")
            sys.exit(2)
        wanted = set(asked)
        for n in asked:
            wanted.update(ALT_NAMES.get(n, ()))
    if args.tui and not args.only:
        if not (sys.stdout.isatty() and sys.stdin.isatty()):
            warn("--tui needs an interactive terminal; using the profile selection instead")
        else:
            entries = catalog_entries()
            names = [n for n, _ in entries]
            pre = [n for n in names if in_set(n, wanted)]
            chosen = curses_selector(names, pre, {n: c for n, c in entries})
            wanted = set(chosen)
            for n in chosen:                      # python repos are matched by bin name / dir / venv
                wanted.update(ALT_NAMES.get(n, ()))
    filtered_go = [(n, m) for (n, m) in go_tools if n in wanted]
    TOTAL_TOOLS[0] = sum(1 for n, _ in catalog_entries() if in_set(n, wanted))
    return wanted, filtered_go


wanted_set, GO_TOOLS_FILTERED = apply_profile(GO_TOOLS)

# ---------- Installing Go-based tools ----------
title("Go tools")


def install_go_tool(bin_name, module_spec):
    if bin_name not in wanted_set:
        summary_row(bin_name, "SKIP", note=f"not in profile {args.profile}")
        return
    if present_and_healthy(bin_name):
        p = path_or_dash(bin_name)
        if not _under(Path(p).parent, Path(BIN_DIR)) and _under(Path(p).parent, Path(USER_HOME) / "go" / "bin"):
            log(f"{bin_name}: only in ~/go/bin; linking into {BIN_DIR}")
            if sudo_install(Path(p), bin_name, BIN_DIR) != "-":
                p = path_or_dash(bin_name)
        ver = get_version(bin_name)
        summary_row(bin_name, "OK", path=p, version=ver if ver != "-" else None)
        skip_ok(f"{bin_name}")
        return
    if bin_name == "naabu" and PKG_MGR == "apt":
        run_checked([*SUDO, "apt-get", "update", "-y"], "apt update for naabu")
        run_checked([*SUDO, "apt-get", "install", "-y", "libpcap-dev"], "install libpcap-dev for naabu")
    cmd = shell_export_prefix() + f"GO111MODULE=on go install -v {module_spec}"
    rc, _ = retry_run(["bash", "-c", cmd], attempts=3)
    if rc != 0:
        summary_row(bin_name, "FAILED", note="go install failed")
        warn(f"{bin_name}: go install failed")
        return
    src = Path(USER_HOME) / "go" / "bin" / bin_name
    if not src.exists():
        alt = Path(USER_HOME) / "go" / "bin" / Path(module_spec.split("@")[0]).name
        if alt.exists():
            src = alt
    if src.exists() and bin_name in CLASH:
        ok_installed(bin_name, str(src))
        summary_row(bin_name, "OK", path=str(src), note=f"name clash with {CLASH[bin_name]}; use {src}", version=None)
        return
    if src.exists():
        dest = sudo_install(src, bin_name, BIN_DIR)
        if dest != "-":
            p = path_or_dash(bin_name)
            ver = get_version(bin_name)
            summary_row(bin_name, "OK", path=p, version=ver if ver != "-" else None)
            return
        summary_row(bin_name, "FAILED", note="install to bin dir failed")
        return
    summary_row(bin_name, "WARN", note="built but no binary found in GOPATH/bin")


for n, m in GO_TOOLS_FILTERED:
    install_go_tool(n, m)

# ---------- Native packages ----------
title("Native tools")
PKG_GO_FALLBACK = {
    "subfinder": "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    "assetfinder": "github.com/tomnomnom/assetfinder@latest",
    "amass": "github.com/owasp-amass/amass/v5/cmd/amass@latest",
}


def install_release_zip(tool: str, url: str, member: Optional[str] = None) -> bool:
    """Download a zip release, extract in a temp dir (never the CWD), install the binary."""
    member = member or tool
    tmp = Path(tempfile.mkdtemp(prefix=f"{tool}_rel_"))
    try:
        z = tmp / "pkg.zip"
        if not robust_fetch(url, z, attempts=3):
            return False
        if run(["unzip", "-o", str(z), "-d", str(tmp)], capture=True)[0] != 0:
            return False
        found = next((c for c in tmp.rglob(member) if c.is_file()), None)
        if not found:
            warn(f"{tool}: '{member}' not found in archive")
            return False
        return sudo_install(found, tool, BIN_DIR) != "-"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def feroxbuster_release_url() -> Optional[str]:
    asset = {"amd64": "x86_64-linux-feroxbuster.zip", "arm64": "aarch64-linux-feroxbuster.zip"}.get(ARCH)
    return f"https://github.com/epi052/feroxbuster/releases/latest/download/{asset}" if asset and OS == "linux" else None


def install_pkg(name):
    if name not in wanted_set:
        summary_row(name, "SKIP", note=f"not in profile {args.profile}")
        return
    if args.no_system_packages and not which_plus(name):
        summary_row(name, "MISSING", note="system packages disabled (--no-system-packages)")
        return
    if present_and_healthy(name):
        summary_row(name, "OK", path=path_or_dash(name), version=get_version(name))
        skip_ok(f"{name}")
        return
    if PKG_MGR == "apt":
        rc, _ = run([*SUDO, "apt-get", "install", "-y", name], show_fail=False)
    elif PKG_MGR == "brew":
        rc, _ = run(["brew", "install", name], show_fail=False)
    elif PKG_MGR == "dnf":
        rc, _ = run([*SUDO, "dnf", "install", "-y", name], show_fail=False)
    elif PKG_MGR == "pacman":
        rc, _ = run([*SUDO, "pacman", "-S", "--noconfirm", name], show_fail=False)
    elif PKG_MGR == "apk":
        rc, _ = run([*SUDO, "apk", "add", "--no-cache", name], show_fail=False)
    elif PKG_MGR == "zypper":
        rc, _ = run([*SUDO, "zypper", "--non-interactive", "install", "-y", name], show_fail=False)
    else:
        rc = 1
    if rc == 0 and which_plus(name):
        summary_row(name, "OK", path=path_or_dash(name), version=get_version(name))
        ok_installed(name, path_or_dash(name))
        return
    if name == "feroxbuster":
        url = feroxbuster_release_url()
        if url:
            log("feroxbuster: package not available; trying official release binary")
            if install_release_zip("feroxbuster", url):
                summary_row(name, "OK", path=path_or_dash(name), version=get_version(name))
                ok("feroxbuster: installed from release")
                return
    if name in PKG_GO_FALLBACK:
        mod = PKG_GO_FALLBACK[name]
        log(f"{name}: package not available; trying Go fallback")
        rc, _ = retry_run(["bash", "-c", shell_export_prefix() + f"GO111MODULE=on go install -v {mod}"])
        if rc == 0:
            src = go_find_binary(name)
            if src:
                dest = sudo_install(Path(src), name, BIN_DIR)
                if dest != "-":
                    summary_row(name, "OK", path=path_or_dash(name), version=get_version(name))
                    return
    summary_row(name, "FAILED", note=f"{name} not available via {PKG_MGR or 'system'}")
    warn(f"{name}: install failed")


for p in NATIVE_PKGS:
    install_pkg(p)

# ---------- Workspace builds ----------
title("Source builds")


def _repo_looks_sane(repo_dir: Path) -> bool:
    """A usable clone has a .git dir (or at least source files) and is not an empty shell."""
    return (repo_dir / ".git").exists() or any(repo_dir.glob("*.py")) or (repo_dir / "Makefile").exists() or (repo_dir / "CMakeLists.txt").exists()


def clone_or_refresh_repo(repo_url: str, repo_dir: Path, name: str) -> bool:
    ensure_dir(repo_dir.parent)
    if repo_dir.exists() and any(repo_dir.iterdir()):
        _flog(f"{name}: repo already present")
        return True
    tmpdir = Path(tempfile.mkdtemp(prefix=f"{name}_", dir=TOOLS_DIR))
    if not run_checked(["git", "clone", "--depth=1", repo_url, str(tmpdir)], f"clone {name}", retries=3)[0]:
        shutil.rmtree(tmpdir, ignore_errors=True)
        return False
    run(["rm", "-rf", str(repo_dir)])
    try:
        tmpdir.replace(repo_dir)
    except Exception:
        if run(["mv", str(tmpdir), str(repo_dir)])[0] != 0:
            return False
    return True


def build_workspace_tool(name):
    if name not in wanted_set:
        summary_row(name, "SKIP", note=f"not in profile {args.profile}")
        return
    if present_and_healthy(name):
        summary_row(name, "OK", path=path_or_dash(name))
        skip_ok(f"{name}")
        return
    repo_urls = {
        "urldedupe": "https://github.com/ameenmaali/urldedupe.git",
        "duplicut": "https://github.com/nil0x42/duplicut",
    }
    repo_dir = Path(TOOLS_DIR) / name
    if repo_dir.exists() and any(repo_dir.iterdir()) and not _repo_looks_sane(repo_dir):
        warn(f"{name}: existing source looks damaged -> re-cloning")
        safe_rm(repo_dir, tree=True)
    if not clone_or_refresh_repo(repo_urls[name], repo_dir, name):
        summary_row(name, "FAILED", note="git clone failed")
        return
    if name == "urldedupe":
        build_dir = repo_dir / "build"
        ensure_dir(build_dir)
        if not run_checked(["cmake", "-S", str(repo_dir), "-B", str(build_dir)], f"cmake configure for {name}")[0]:
            summary_row(name, "FAILED", note="cmake configure failed")
            return
        if not run_checked(["cmake", "--build", str(build_dir), "-j", str(cpu_count())], f"cmake build for {name}")[0]:
            summary_row(name, "FAILED", note="cmake build failed")
            return
        candidates = [build_dir / "urldedupe", repo_dir / "urldedupe"]
        bin_src = next((c for c in candidates if c.exists()), None)
        if not bin_src:
            summary_row(name, "FAILED", note="built binary missing")
            return
    else:
        if not run_checked(["make", f"-j{cpu_count()}"], f"make for {name}", cwd=str(repo_dir))[0]:
            summary_row(name, "FAILED", note="make failed")
            return
        bin_src = repo_dir / "duplicut"
        if not bin_src.exists():
            summary_row(name, "FAILED", note="built binary missing")
            return
    installed = sudo_install(bin_src, name, BIN_DIR)
    if installed != "-":
        summary_row(name, "OK", path=installed)
        return
    summary_row(name, "FAILED", note="install failed")


for t in WORKSPACE_TOOLS:
    build_workspace_tool(t)

# ---------- Python repos ----------
title("Python tools")


def create_launcher(bin_out: Path, py: str, target: Path):
    content = f'#!/usr/bin/env bash\n"{py}" "{target}" "$@"\n'
    fd, tmp_name = tempfile.mkstemp(prefix="ln_", suffix=".sh")
    os.close(fd)
    tmp_launch = Path(tmp_name)
    tmp_launch.write_text(content)
    rc, _ = run([*BIN_SUDO, "install", "-m", "0755", str(tmp_launch), str(bin_out)])
    try:
        tmp_launch.unlink()
    except Exception:
        pass
    return rc == 0



def install_python_tool_from_repo(repo_url, dir_name, entry_script, venv_name):
    bin_name = py_bin_name(dir_name, entry_script)
    if (bin_name not in wanted_set) and (dir_name not in wanted_set) and (venv_name not in wanted_set):
        summary_row(bin_name, "SKIP", note=f"not in profile {args.profile}")
        return
    if present_and_healthy(bin_name):
        summary_row(bin_name, "OK", path=path_or_dash(bin_name))
        skip_ok(f"{bin_name}")
        return
    repo_dir = Path(TOOLS_DIR) / dir_name
    ensure_dir(Path(TOOLS_DIR))
    if repo_dir.exists() and any(repo_dir.iterdir()):
        expected = secretfinder_repo_path() if dir_name == "SecretFinder" else (repo_dir / entry_script)
        if dir_name not in PY_PIP and not expected.exists():
            warn(f"{bin_name}: entry script missing in existing repo -> re-cloning")
            safe_rm(repo_dir, tree=True)
        elif not _repo_looks_sane(repo_dir) and dir_name not in PY_PIP:
            warn(f"{bin_name}: existing repo looks damaged -> re-cloning")
            safe_rm(repo_dir, tree=True)
    if not clone_or_refresh_repo(repo_url, repo_dir, dir_name):
        summary_row(bin_name, "FAILED", note="git clone failed")
        return
    venv_dir = Path(TOOLS_DIR) / ".venvs" / venv_name
    ensure_dir(venv_dir.parent)
    if not run_checked(["python3", "-m", "venv", str(venv_dir)], f"create venv for {bin_name}")[0]:
        summary_row(bin_name, "FAILED", note="venv create failed")
        return
    py = str(venv_dir / "bin" / "python")
    if not run_checked([py, "-m", "pip", "install", "--upgrade", "pip", "setuptools", "wheel"], f"upgrade pip tooling for {bin_name}")[0]:
        summary_row(bin_name, "FAILED", note="pip bootstrap failed")
        return
    if dir_name in PY_PIP:
        if not run_checked([py, "-m", "pip", "install", str(repo_dir)], f"pip install {bin_name}", retries=3)[0]:
            summary_row(bin_name, "FAILED", note="pip install failed")
            return
        console = venv_dir / "bin" / PY_PIP[dir_name]
        if not console.exists():
            summary_row(bin_name, "FAILED", note="console script missing after pip install")
            return
        if sudo_install(console, bin_name, BIN_DIR) == "-":
            summary_row(bin_name, "FAILED", note="launcher install failed")
            return
        p = path_or_dash(bin_name)
        if p != "-":
            pass   # sudo_install already printed the uniform line
        summary_row(bin_name, "OK" if p != "-" else "FAILED", path=(p if p != "-" else None), note="-" if p != "-" else "not found after install")
        return
    req = repo_dir / "requirements.txt"
    if req.exists():
        txt = req.read_text()
        filtered = []
        for line in txt.splitlines():
            l = line.strip().lower()
            if not l or l.startswith("#"):
                filtered.append(line)
                continue
            if l.startswith("windows-curses") or l.startswith("pywin32") or l.startswith("pypiwin32"):
                continue
            filtered.append(line)
        fd, tmp_req_name = tempfile.mkstemp(prefix="req_", suffix=".txt", dir=TOOLS_DIR)
        os.close(fd)
        tmp_req = Path(tmp_req_name)
        tmp_req.write_text("\n".join(filtered))
        good = run_checked([py, "-m", "pip", "install", "-r", str(tmp_req)], f"install requirements for {bin_name}", retries=3)[0]
        try:
            tmp_req.unlink()
        except Exception:
            pass
        if not good:
            summary_row(bin_name, "FAILED", note="requirements install failed")
            return
    target = secretfinder_repo_path() if dir_name == "SecretFinder" else (repo_dir / entry_script)
    bin_out = Path(BIN_DIR) / ("secretfinder" if dir_name == "SecretFinder" else bin_name)
    if not target.exists():
        summary_row(bin_name, "FAILED", note="entry script missing")
        return
    if not create_launcher(bin_out, py, target):
        summary_row(bin_name, "FAILED", note="launcher install failed")
        return
    p = path_or_dash(bin_name)
    if p != "-":
        ok_installed(bin_name, p)
        summary_row(bin_name, "OK", path=p)
        return
    summary_row(bin_name, "FAILED", note="launcher not found after install")


for repo in PY_REPOS:
    install_python_tool_from_repo(*repo)

# ---------- pipx apps ----------
title("pipx apps")


def pipx_install(pkg, bin_name):
    if bin_name not in wanted_set:
        summary_row(bin_name, "SKIP", note=f"not in profile {args.profile}")
        return
    if present_and_healthy(bin_name):
        summary_row(bin_name, "OK", path=path_or_dash(bin_name), version=get_version(bin_name))
        skip_ok(f"{bin_name}")
        return
    px = shutil.which("pipx") or str(Path(USER_HOME) / ".local" / "bin" / "pipx")
    if Path(px).exists():
        run([px, "ensurepath"])
        rc, _ = run([px, "install", pkg])
        if rc != 0 and bin_name == "uro":
            rc, _ = run([px, "install", "git+https://github.com/s0md3v/uro.git"])
        if rc == 0:
            src = pipx_find_binary(bin_name)
            if src:
                dest = sudo_install(Path(src), bin_name, BIN_DIR)
                if dest != "-":
                    summary_row(bin_name, "OK", path=path_or_dash(bin_name), version=get_version(bin_name))
                    return
    venv_dir = Path(TOOLS_DIR) / ".venvs" / bin_name
    ensure_dir(venv_dir.parent)
    if not run_checked(["python3", "-m", "venv", str(venv_dir)], f"create fallback venv for {bin_name}")[0]:
        summary_row(bin_name, "FAILED", note="venv create failed")
        return
    py = str(venv_dir / "bin" / "python")
    if not run_checked([py, "-m", "pip", "install", "--upgrade", "pip", "setuptools", "wheel"], f"upgrade pip tooling for {bin_name}")[0]:
        summary_row(bin_name, "FAILED", note="pip bootstrap failed")
        return
    install_target = "git+https://github.com/s0md3v/uro.git" if bin_name == "uro" else pkg
    if not run_checked([py, "-m", "pip", "install", install_target], f"install {bin_name} in fallback venv")[0]:
        summary_row(bin_name, "FAILED", note="package install failed")
        return
    launcher = Path(BIN_DIR) / bin_name
    bin_in_venv = Path(venv_dir) / "bin" / bin_name
    if bin_in_venv.exists():
        if sudo_install(bin_in_venv, bin_name, BIN_DIR) == "-":
            summary_row(bin_name, "FAILED", note="binary install failed")
            return
    else:
        content = f'#!/usr/bin/env bash\n"{py}" -m {bin_name} "$@"\n'
        fd, tmp_name = tempfile.mkstemp(prefix="ln_", suffix=".sh")
        os.close(fd)
        tmpf = Path(tmp_name)
        tmpf.write_text(content)
        rc, _ = run([*BIN_SUDO, "install", "-m", "0755", str(tmpf), str(launcher)])
        try:
            tmpf.unlink()
        except Exception:
            pass
        if rc != 0:
            summary_row(bin_name, "FAILED", note="launcher install failed")
            return
    p = path_or_dash(bin_name)
    if p != "-":
        summary_row(bin_name, "OK", path=p)
        return
    summary_row(bin_name, "FAILED", note="not found after install")


for x in PY_PIPX:
    pipx_install(*x)

# ---------- gf + patterns ----------
if "gf" in wanted_set:
    title("gf patterns")
    if not which_plus("gf"):
        rc, _ = retry_run(["bash", "-c", shell_export_prefix() + "go install github.com/tomnomnom/gf@latest"])
        src = Path(USER_HOME, "go/bin/gf")
        if rc == 0 and src.exists():
            sudo_install(src, "gf", BIN_DIR)
    patterns_repo = Path(TOOLS_DIR, "Gf-Patterns")
    if not Path(GF_DIR).exists() or not any(Path(GF_DIR).iterdir()):
        if not patterns_repo.exists():
            run_checked(["git", "clone", "https://github.com/1ndianl33t/Gf-Patterns.git", str(patterns_repo)], "clone Gf-Patterns")
        ensure_dir(Path(GF_DIR))
        if patterns_repo.exists():
            for j in patterns_repo.glob("*.json"):
                shutil.copy2(j, GF_DIR)
            ok(f"Installed patterns → {GF_DIR}")
    p = path_or_dash("gf")
    summary_row("gf", "OK" if p != "-" else "MISSING", path=(p if p != "-" else None), version=(get_version("gf") if p != "-" else None))

# ---------- Special tools ----------
def special_skipped(name: str) -> bool:
    if name not in wanted_set:
        summary_row(name, "SKIP", note=f"not in profile {args.profile}")
        return True
    return False


def install_findomain():
    if special_skipped("findomain"):
        return
    title("findomain")
    if present_and_healthy("findomain"):
        summary_row("findomain", "OK", path=path_or_dash("findomain"), version=get_version("findomain"))
        skip_ok("findomain")
        return
    if OS == "linux":
        asset = "findomain-linux.zip" if ARCH == "amd64" else "findomain-aarch64.zip"
        base = "https://github.com/findomain/findomain/releases"
        url = f"{base}/latest/download/{asset}" if FINDOMAIN_VER == "latest" else f"{base}/download/{FINDOMAIN_VER}/{asset}"
        if not install_release_zip("findomain", url):
            summary_row("findomain", "FAILED", note="download/install error")
            return
    elif OS == "darwin" and shutil.which("brew"):
        if run(["brew", "install", "findomain"])[0] != 0:
            summary_row("findomain", "FAILED", note="brew install failed")
            return
    p = path_or_dash("findomain")
    summary_row("findomain", "OK" if p != "-" else "MISSING", path=(p if p != "-" else None), version=(get_version("findomain") if p != "-" else None))


def install_aquatone():
    if special_skipped("aquatone"):
        return
    title("aquatone")
    if present_and_healthy("aquatone"):
        summary_row("aquatone", "OK", path=path_or_dash("aquatone"), version=get_version("aquatone"))
        skip_ok("aquatone")
        return
    base = f"https://github.com/michenriksen/aquatone/releases/download/v{AQUATONE_VER}"

    def aquatone_from_go(ver):
        rc, _ = retry_run(["bash", "-c", shell_export_prefix() + f"go install github.com/michenriksen/aquatone@v{ver}"], attempts=2)
        src = Path(USER_HOME, "go/bin/aquatone")
        if rc == 0 and src.exists():
            return sudo_install(src, "aquatone", BIN_DIR) != "-"
        return False

    def aquatone_from_source(ver):
        """v1.7.0 predates Go modules: `go install` breaks on current dependencies. Build a pinned copy instead."""
        tmp = Path(tempfile.mkdtemp(prefix="aquatone_src_"))
        try:
            src = tmp / "aq"
            if not run_checked(["git", "clone", "--depth=1", "--branch", f"v{ver}", "https://github.com/michenriksen/aquatone.git", str(src)], "clone aquatone", retries=3)[0]:
                return False
            gofl = {**os.environ, "GOFLAGS": "-mod=mod"}
            if not (src / "go.mod").exists():
                if not run_checked(["go", "mod", "init", "github.com/michenriksen/aquatone"], "go mod init aquatone", cwd=str(src), env=gofl, capture=True)[0]:
                    return False
            rx = src / "parsers" / "regex.go"
            if rx.exists():   # xurls.Relaxed became a variable in newer releases
                rx.write_text(rx.read_text().replace("xurls.Relaxed()", "xurls.Relaxed"))
            run(["go", "mod", "tidy"], cwd=str(src), env=gofl, capture=True)
            out = tmp / "aquatone"
            if not run_checked(["go", "build", "-o", str(out), "."], "go build aquatone", cwd=str(src), env=gofl, retries=2)[0]:
                return False
            return sudo_install(out, "aquatone", BIN_DIR) != "-"
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    done = False
    if OS == "linux":
        done = install_release_zip("aquatone", f"{base}/aquatone_linux_{'arm64' if ARCH == 'arm64' else 'amd64'}_{AQUATONE_VER}.zip") or aquatone_from_go(AQUATONE_VER)
    elif OS == "darwin":
        done = aquatone_from_source(AQUATONE_VER)
        if not done:
            warn("Source build failed; trying prebuilt macOS amd64 (needs Rosetta on Apple Silicon).")
            done = install_release_zip("aquatone", f"{base}/aquatone_macos_amd64_{AQUATONE_VER}.zip")
            if done:
                warn("If execution fails, install Rosetta: sudo softwareupdate --install-rosetta --agree-to-license")
    if not done:
        summary_row("aquatone", "FAILED", note="download & build failed")
        return
    p = path_or_dash("aquatone")
    summary_row("aquatone", "OK" if p != "-" else "MISSING", path=(p if p != "-" else None), version=(get_version("aquatone") if p != "-" else None))


def cargo_bin() -> Optional[str]:
    c = shutil.which("cargo") or str(Path(USER_HOME) / ".cargo" / "bin" / "cargo")
    return c if Path(c).exists() else None


def bootstrap_rustup() -> bool:
    """Official rustup installer (downloaded to a file first, not piped into a shell)."""
    log("Installing a current Rust toolchain via rustup (distro rust is often too old)")
    tmp = Path(tempfile.mkdtemp(prefix="rustup_"))
    try:
        script = tmp / "rustup-init.sh"
        if not robust_fetch("https://sh.rustup.rs", script, attempts=3):
            return False
        if run(["sh", str(script), "-y", "--profile", "minimal", "--no-modify-path"])[0] != 0:
            return False
        rebuild_path()
        return cargo_bin() is not None
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def cargo_install_tool(crate: str, binname: str) -> bool:
    cargo = cargo_bin()
    if not cargo and not bootstrap_rustup():
        return False
    cargo = cargo_bin()
    rc, _ = run([cargo, "install", "--locked", crate])
    if rc != 0 and "/.cargo/" not in (cargo or ""):
        warn(f"cargo install {crate} failed with distro cargo; retrying with rustup toolchain")
        if bootstrap_rustup():
            rc, _ = run([cargo_bin(), "install", "--locked", crate])
    if rc != 0:
        return False
    built = Path(USER_HOME) / ".cargo" / "bin" / binname
    return built.exists() and sudo_install(built, binname, BIN_DIR) != "-"


def install_rustscan():
    if special_skipped("rustscan"):
        return
    title("rustscan")
    if present_and_healthy("rustscan"):
        summary_row("rustscan", "OK", path=path_or_dash("rustscan"), version=get_version("rustscan"))
        skip_ok("rustscan")
        return
    done = False
    if OS == "linux":
        repo = "https://github.com/bee-san/RustScan/releases/download"
        if ARCH == "amd64":
            tmp = Path(tempfile.mkdtemp(prefix="rustscan_deb_"))
            try:
                deb = tmp / f"rustscan_{RUSTSCAN_VER}_amd64.deb"
                if robust_fetch(f"{repo}/{RUSTSCAN_VER}/{deb.name}", deb, attempts=3):
                    rc, _ = run([*SUDO, "dpkg", "-i", str(deb)], show_fail=False)
                    if rc != 0 and PKG_MGR == "apt":
                        run_checked([*SUDO, "apt-get", "-f", "install", "-y"], "apt fix broken install for rustscan")
                    done = bool(which_plus("rustscan"))
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
        elif ARCH == "arm64":
            done = install_release_zip("rustscan", f"{repo}/2.4.1/aarch64-linux-rustscan.zip")
        if not done:
            warn("Prebuilt rustscan unavailable for this arch/version; building with cargo (takes a few minutes)")
            done = cargo_install_tool("rustscan", "rustscan")
    elif OS == "darwin" and shutil.which("brew"):
        done = run_checked(["brew", "install", "rustscan"], "brew install rustscan")[0]
    p = path_or_dash("rustscan")
    summary_row("rustscan", "OK" if p != "-" else "MISSING", path=(p if p != "-" else None), version=(get_version("rustscan") if p != "-" else None))


for fn in (install_findomain, install_aquatone, install_rustscan):
    fn()

# ---------- Finalize ----------
title("Finalize")


def fix_ownership(path: Path, label: str):
    """chown only entries that are not already owned by the user (fast on big Go caches)."""
    if not path.exists() or IS_ROOT and USER_NAME == "root":
        return
    rc, out = run(["find", str(path), "!", "-user", USER_NAME, "-print", "-quit"], capture=True)
    if rc == 0 and not out.strip():
        return                      # everything already belongs to the user: no sudo, no prompt
    run_checked([*SUDO, "find", str(path), "!", "-user", USER_NAME, "-exec", "chown", USER_NAME, "{}", "+"], f"fix ownership: {label}")


fix_ownership(Path(USER_HOME) / "go", "go dir")
fix_ownership(Path(TOOLS_DIR), "tools dir")
fix_ownership(Path(GF_DIR), "gf dir")

up = go_find_binary("urlprobe")
if up and not shutil.which("urlprobe"):
    sudo_install(Path(up), "urlprobe", BIN_DIR)
    ok("Ensured urlprobe on PATH at /usr/local/bin/urlprobe")

print_summary()
sys.exit(exit_code())
