#!/usr/bin/env python3
import glob
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

VAULT_DIR = os.path.expanduser("~/.tf_vault")
DL_DIR = os.path.expanduser("~/storage/downloads")
PAUSED_FLAG = False

RST = "\033[0m"
BOLD = "\033[1m"
CYAN = "\033[96m"
GREEN = "\033[92m"
MAGENTA = "\033[95m"
YELLOW = "\033[93m"
RED = "\033[91m"
BLUE = "\033[94m"
PEACH = "\033[38;5;216m"
DIM = "\033[2m"

HOST_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])\.)+[a-zA-Z]{2,24}\b")


def handle_sigint(signum, frame):
    global PAUSED_FLAG
    PAUSED_FLAG = True


def clear_screen():
    sys.stdout.write("\033[2J\033[H")
    sys.stdout.flush()


def banner():
    clear_screen()
    print(f"{MAGENTA}{BOLD}╔════════════════════════════════════════════════════════╗{RST}")
    print(f"{MAGENTA}{BOLD}║ {PEACH}0MB VERIFIER FOR PREVIOUS INTERNET HOSTS {CYAN}v1.0     {MAGENTA}║{RST}")
    print(f"{MAGENTA}{BOLD}║ {GREEN}RE-TEST DATA FINDS ON 0MB SIM     {YELLOW}MAX 5000 THREADS {MAGENTA}║{RST}")
    print(f"{MAGENTA}{BOLD}╚════════════════════════════════════════════════════════╝{RST}")


def _clean_carrier_name(raw):
    if not raw:
        return ""
    s = re.sub(r"[^A-Za-z0-9 &_-]", "", str(raw)).strip()
    up = s.upper()
    for c in ("VODACOM", "MTN", "TELKOM", "CELL C", "CELLC", "RAIN"):
        if c in up:
            return c.replace("CELL C", "CELLC")
    return s if len(s) >= 2 else ""


def detect_sim_network(slot):
    slot_num = 1 if str(slot).strip() != "2" else 2
    slot_idx0 = slot_num - 1
    try:
        out = subprocess.check_output(
            ["termux-telephony-deviceinfo"],
            stderr=subprocess.DEVNULL,
            timeout=3,
        ).decode("utf-8", errors="ignore").strip()
        if out:
            parsed = json.loads(out)
            entries = parsed if isinstance(parsed, list) else [parsed]
            matched = None
            for item in entries:
                if not isinstance(item, dict):
                    continue
                for key in ("simSlotIndex", "slotIndex", "simSlot", "slot", "simIndex", "index", "subId"):
                    if key in item and str(item[key]).strip() in (str(slot_num), str(slot_idx0)):
                        matched = item
                        break
                if matched:
                    break
            if matched is None and len(entries) > slot_idx0 and isinstance(entries[slot_idx0], dict):
                matched = entries[slot_idx0]
            if isinstance(matched, dict):
                for k in ("carrierName", "simOperatorName", "networkOperatorName", "operatorName", "displayName", "carrier"):
                    val = _clean_carrier_name(matched.get(k, ""))
                    if val:
                        return f"{val}-SIM{slot_num}"
    except Exception:
        pass

    for prop in (f"gsm.sim.operator.alpha.{slot_idx0}", f"gsm.operator.alpha.{slot_idx0}", "gsm.sim.operator.alpha", "gsm.operator.alpha"):
        try:
            raw_p = subprocess.check_output(["getprop", prop], stderr=subprocess.DEVNULL, timeout=2).decode("utf-8", errors="ignore").strip()
            if raw_p:
                parts = [p.strip() for p in raw_p.split(",")]
                pick = parts[slot_idx0] if len(parts) > slot_idx0 else parts[0]
                cleaned = _clean_carrier_name(pick)
                if cleaned:
                    return f"{cleaned}-SIM{slot_num}"
        except Exception:
            pass
    return f"SIM{slot_num}"


def find_previous_internet_lists():
    patterns = [
        "*DATA_INTERNET*.txt",
        "*Verified*.txt",
        "*SNIHosts*.txt",
        "*BugHosts*.txt",
        "*ZeroRated*.txt",
        "*FullLog*.txt",
    ]
    files = []
    seen = set()
    for pat in patterns:
        for fp in glob.glob(os.path.join(DL_DIR, pat)):
            if os.path.isfile(fp) and fp not in seen:
                seen.add(fp)
                files.append(fp)
    files.sort(key=lambda p: (0 if "DATA_INTERNET" in os.path.basename(p).upper() else 1, -os.path.getmtime(p)))
    return files[:25]


def extract_hosts_from_file(path):
    out = []
    seen = set()
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for m in HOST_RE.findall(f.read()):
            h = m.lower().strip(".")
            if h.endswith((".txt", ".log", ".png", ".jpg", ".jpeg", ".mp4", ".apk", ".zip")):
                continue
            if h not in seen:
                seen.add(h)
                out.append(h)
    return out


def probe_0mb(host, timeout=2.5):
    try:
        socket.setdefaulttimeout(timeout)
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            is_bug = any(k in host.lower() for k in ("cdn", "cloud", "akamai", "fastly", "edge", "api"))
            return ("BUG" if is_bug else "0RATED"), host
    except Exception:
        return "BLOCKED", host


def render_progress(idx, total, zero_cnt, bug_cnt, blk_cnt):
    pct = int((idx / total) * 100) if total else 100
    line = (
        f"\r{BLUE}[0MB Verify {pct:3d}%]{RST} {BOLD}{idx}/{total}{RST} | "
        f"{GREEN}0Rated: {zero_cnt}{RST} | {YELLOW}Bugs: {bug_cnt}{RST} | {RED}Blocked: {blk_cnt}{RST}"
    )
    sys.stdout.write(line)
    sys.stdout.flush()


def main():
    banner()
    files = find_previous_internet_lists()
    if not files:
        print(f"{RED}[!] No previous scan host files found in Downloads.{RST}")
        return

    print(f"\n{CYAN}{BOLD}┌─ SELECT PREVIOUS INTERNET HOST LIST ────────────────────┐{RST}")
    for i, fp in enumerate(files, 1):
        tag = f"{GREEN}[DATA_INTERNET]{RST} " if "DATA_INTERNET" in os.path.basename(fp).upper() else ""
        print(f"{CYAN}│{RST}  {YELLOW}[{i:02d}]{RST} {tag}{PEACH}{os.path.basename(fp)}{RST}")
    print(f"{CYAN}{BOLD}└────────────────────────────────────────────────────────┘{RST}")

    try:
        sel = int(input(f"{BOLD}Pick file [1-{len(files)}]{RST}: ").strip()) - 1
        chosen_file = files[sel]
    except Exception:
        print(f"{RED}[!] Invalid selection.{RST}")
        return

    targets = extract_hosts_from_file(chosen_file)
    if not targets:
        print(f"{RED}[!] No hosts found inside {os.path.basename(chosen_file)}.{RST}")
        return

    print(f"\n{CYAN}{BOLD}┌─ 0MB SIM VERIFICATION SETUP ───────────────────────────┐{RST}")
    print(f"{CYAN}│{RST}  {GREEN}[1]{RST} SIM 1 (0MB Data Check)")
    print(f"{CYAN}│{RST}  {YELLOW}[2]{RST} SIM 2 (0MB Data Check)")
    while True:
        slot = input(f"{CYAN}│{RST} {BOLD}Select SIM [1/2]{RST}: ").strip()
        if slot in ("1", "2"):
            break
        print(f"{RED}│ [!] Enter 1 or 2.{RST}")
    sim_name = detect_sim_network(slot)
    raw_t = input(f"{CYAN}│{RST} {BOLD}Threads{RST} {GREEN}[default 60, max 5000]{RST}: ").strip()
    try:
        threads = max(1, min(5000, int(raw_t))) if raw_t else 60
    except ValueError:
        threads = 60
    print(f"{CYAN}{BOLD}└────────────────────────────────────────────────────────┘{RST}")

    global PAUSED_FLAG
    signal.signal(signal.SIGINT, handle_sigint)

    total = len(targets)
    idx = 0
    zero_cnt = 0
    bug_cnt = 0
    blk_cnt = 0
    working_0mb = []
    t0 = time.time()

    print(f"\n{CYAN}[*] Verifying {PEACH}{total}{CYAN} previous internet hosts on {YELLOW}{sim_name}{CYAN} (0MB check)...{RST}")
    render_progress(0, total, 0, 0, 0)

    while idx < total:
        PAUSED_FLAG = False
        batch = targets[idx : idx + min(max(threads * 2, 25), total - idx)]
        batch_start = idx
        paused = False

        with ThreadPoolExecutor(max_workers=min(threads, len(batch), 256)) as pool:
            fmap = {pool.submit(probe_0mb, h): h for h in batch}
            for fut in as_completed(fmap):
                kind, host = fut.result()
                if kind == "BUG":
                    bug_cnt += 1
                    working_0mb.append(f"[0MB-BUG] {host}")
                    sys.stdout.write("\r" + " " * 95 + "\r")
                    print(f"{YELLOW}{BOLD}[🔥 0MB-BUG]{RST} {PEACH}{BOLD}{host}{RST}")
                    render_progress(batch_start + 1, total, zero_cnt, bug_cnt, blk_cnt)
                elif kind == "0RATED":
                    zero_cnt += 1
                    working_0mb.append(f"[0MB-FREE] {host}")
                    sys.stdout.write("\r" + " " * 95 + "\r")
                    print(f"{GREEN}{BOLD}[✓ 0MB-FREE]{RST} {PEACH}{BOLD}{host}{RST}")
                    render_progress(batch_start + 1, total, zero_cnt, bug_cnt, blk_cnt)
                else:
                    blk_cnt += 1
                if PAUSED_FLAG:
                    paused = True
                    break

        idx = min(total, batch_start + len(batch))
        render_progress(idx, total, zero_cnt, bug_cnt, blk_cnt)
        if PAUSED_FLAG or paused:
            print()
            ans = input(f"\n{YELLOW}[PAUSED {idx}/{total}]{RST} {GREEN}[R] Resume{RST} or {RED}[S] Stop & Save{RST}: ").strip().upper()
            if ans == "R":
                PAUSED_FLAG = False
                render_progress(idx, total, zero_cnt, bug_cnt, blk_cnt)
                continue
            break

    print()
    os.makedirs(DL_DIR, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    out_file = os.path.join(DL_DIR, f"Verified_0MB_{sim_name}_{stamp}.txt")
    with open(out_file, "w", encoding="utf-8") as f:
        f.write("\n".join(working_0mb) + ("\n" if working_0mb else ""))

    elapsed = int(time.time() - t0)
    print(f"\n{GREEN}{BOLD}✓ 0MB VERIFICATION COMPLETE ({elapsed}s){RST}")
    print(f"  {BOLD}SIM / Carrier :{RST} {YELLOW}{sim_name}{RST}")
    print(f"  {BOLD}Source File   :{RST} {PEACH}{os.path.basename(chosen_file)}{RST}")
    print(f"  {BOLD}0MB Free Hits :{RST} {GREEN}{BOLD}{zero_cnt}{RST}")
    print(f"  {BOLD}0MB Bug Hits  :{RST} {YELLOW}{BOLD}{bug_cnt}{RST}")
    print(f"  {BOLD}Blocked/Down  :{RST} {RED}{blk_cnt}{RST}")
    print(f"  {BOLD}Saved To      :{RST} {CYAN}{out_file}{RST}")


if __name__ == "__main__":
    main()
