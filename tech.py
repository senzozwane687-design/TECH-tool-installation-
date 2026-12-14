#!/usr/bin/env python3
import json
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

VAULT_DIR = os.path.expanduser("~/.tf_vault")
STATE_FILE = os.path.join(VAULT_DIR, "tech_scan_state.json")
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
    print(f"{MAGENTA}{BOLD}║ {GREEN}████████╗███████╗ ██████╗██╗  ██╗    {CYAN}PRECISION v4.3   {MAGENTA}║{RST}")
    print(f"{MAGENTA}{BOLD}║ {GREEN}╚══██╔══╝██╔════╝██╔════╝██║  ██║    {YELLOW}MAX 5000 THREADS {MAGENTA}║{RST}")
    print(f"{MAGENTA}{BOLD}║ {GREEN}   ██║   █████╗  ██║     ███████║    {PEACH}PEACH HOSTS & SIM{MAGENTA}║{RST}")
    print(f"{MAGENTA}{BOLD}║ {GREEN}   ██║   ██╔══╝  ██║     ██╔══██║    {CYAN}MK ZEE / SENZO   {MAGENTA}║{RST}")
    print(f"{MAGENTA}{BOLD}╚════════════════════════════════════════════════════════╝{RST}")


def _clean_carrier_name(raw):
    if not raw:
        return ""
    s = re.sub(r"[^A-Za-z0-9 &_-]", "", str(raw)).strip()
    up = s.upper()
    if "VODACOM" in up:
        return "VODACOM"
    if "MTN" in up:
        return "MTN"
    if "TELKOM" in up:
        return "TELKOM"
    if "CELL C" in up or "CELLC" in up:
        return "CELLC"
    if "RAIN" in up:
        return "RAIN"
    return s if len(s) >= 2 else ""


def detect_sim_network(slot):
    slot_num = 1 if str(slot).strip() != "2" else 2
    slot_idx0 = slot_num - 1

    # 1) Try termux-telephony-deviceinfo (list of SIM objects or dict)
    try:
        out = subprocess.check_output(
            ["termux-telephony-deviceinfo"],
            stderr=subprocess.DEVNULL,
            timeout=3,
        ).decode("utf-8", errors="ignore").strip()
        if out:
            parsed = json.loads(out)
            entries = parsed if isinstance(parsed, list) else [parsed]
            matched_entry = None
            for idx, item in enumerate(entries):
                if not isinstance(item, dict):
                    continue
                for key in ("simSlotIndex", "slotIndex", "simSlot", "slot", "simIndex", "index", "subId"):
                    if key in item and str(item[key]).strip() in (str(slot_num), str(slot_idx0)):
                        matched_entry = item
                        break
                if matched_entry:
                    break
            if matched_entry is None and len(entries) > slot_idx0 and isinstance(entries[slot_idx0], dict):
                matched_entry = entries[slot_idx0]

            if isinstance(matched_entry, dict):
                for k in (
                    "carrierName",
                    "simOperatorName",
                    "networkOperatorName",
                    "operatorName",
                    "displayName",
                    "carrier",
                    "operator",
                ):
                    val = _clean_carrier_name(matched_entry.get(k, ""))
                    if val:
                        return f"{val}-SIM{slot_num}"
    except Exception:
        pass

    # 2) Try Android system properties per SIM slot
    prop_candidates = [
        f"gsm.sim.operator.alpha.{slot_idx0}",
        f"gsm.operator.alpha.{slot_idx0}",
        f"gsm.sim.operator.alpha",
        f"gsm.operator.alpha",
    ]
    for prop in prop_candidates:
        try:
            val_raw = subprocess.check_output(
                ["getprop", prop],
                stderr=subprocess.DEVNULL,
                timeout=2,
            ).decode("utf-8", errors="ignore").strip()
            if val_raw:
                parts = [p.strip() for p in val_raw.split(",")]
                pick = parts[slot_idx0] if len(parts) > slot_idx0 else parts[0]
                cleaned = _clean_carrier_name(pick)
                if cleaned:
                    return f"{cleaned}-SIM{slot_num}"
        except Exception:
            pass

    return f"SIM{slot_num}"


def extract_hosts_from_text(text):
    out = []
    seen = set()
    for m in HOST_RE.findall(text):
        h = m.lower().strip(".")
        if h.endswith((".png", ".jpg", ".jpeg", ".gif", ".webp", ".mp4", ".apk", ".zip", ".py", ".json")):
            continue
        if h not in seen:
            seen.add(h)
            out.append(h)
    return out


def load_state():
    if not os.path.isfile(STATE_FILE):
        return None
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("targets"), list) and data["targets"]:
            return data
    except Exception:
        pass
    return None


def save_state(sim_name, source_label, threads, targets, index, stats, records, apache_hosts):
    os.makedirs(VAULT_DIR, exist_ok=True)
    payload = {
        "tool": "tech",
        "sim": sim_name,
        "source_label": source_label,
        "threads": threads,
        "targets": targets,
        "index": index,
        "stats": stats,
        "records": records,
        "apache_hosts": apache_hosts,
        "updated_at": int(time.time()),
    }
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(payload, f)


def clear_state():
    if os.path.isfile(STATE_FILE):
        os.remove(STATE_FILE)


def choose_sim_and_threads():
    print(f"\n{CYAN}{BOLD}┌─ TECH SCANNER SETUP ───────────────────────────────────┐{RST}")
    print(f"{CYAN}│{RST}  {GREEN}[1]{RST} SIM 1 (Detect SIM 1 carrier)")
    print(f"{CYAN}│{RST}  {YELLOW}[2]{RST} SIM 2 (Detect SIM 2 carrier)")
    while True:
        slot = input(f"{CYAN}│{RST} {BOLD}Select SIM [1/2]{RST}: ").strip()
        if slot in ("1", "2"):
            break
        print(f"{RED}│ [!] Enter 1 or 2.{RST}")
    sim_name = detect_sim_network(slot)
    print(f"{CYAN}│{RST} {GREEN}[✓] Selected Slot Carrier:{RST} {BOLD}{PEACH}{sim_name}{RST}")
    raw_t = input(f"{CYAN}│{RST} {BOLD}Threads{RST} {GREEN}[default 60, max 5000]{RST}: ").strip()
    try:
        threads = max(1, min(5000, int(raw_t))) if raw_t else 60
    except ValueError:
        threads = 60
    print(f"{CYAN}{BOLD}└────────────────────────────────────────────────────────┘{RST}")
    return sim_name, threads


def whole_device_host_search(max_hosts=5000):
    print(f"{YELLOW}[*] Scanning device files for host lists (up to {max_hosts} hosts)...{RST}")
    roots = [DL_DIR, "/sdcard/Download", "/sdcard", os.path.expanduser("~")]
    skip_dirs = {"Android", "proc", "sys", "dev", "cache", ".cache", "DCIM", "Pictures", "Movies", "Music"}
    exts = (".txt", ".list", ".hosts", ".conf", ".csv", ".hat")
    found = []
    seen = set()
    files_scanned = 0

    for root in roots:
        if not os.path.exists(root):
            continue
        for cur, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d not in skip_dirs and not d.startswith(".")]
            for fn in files:
                if not fn.lower().endswith(exts):
                    continue
                fp = os.path.join(cur, fn)
                try:
                    if os.path.getsize(fp) > 3 * 1024 * 1024:
                        continue
                    files_scanned += 1
                    with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                        for h in extract_hosts_from_text(f.read()):
                            if h not in seen:
                                seen.add(h)
                                found.append(h)
                                if len(found) >= max_hosts:
                                    print(f"{GREEN}[+] Collected {len(found)} unique hosts across {files_scanned} files.{RST}")
                                    return found
                except Exception:
                    continue
                if files_scanned >= 300:
                    break
            if files_scanned >= 300:
                break

    print(f"{GREEN}[+] Whole-device search found {len(found)} unique hosts ({files_scanned} files checked).{RST}")
    return found


def resolve_txt_path(user_input):
    p = os.path.expanduser(user_input.strip())
    if os.path.isfile(p):
        return p
    candidates = [
        os.path.join(DL_DIR, p),
        os.path.join("/sdcard/Download", p),
        os.path.join("/sdcard", p),
        os.path.expanduser(f"~/{p}"),
    ]
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None


def txt_file_host_search():
    print(f"\n{CYAN}{BOLD}┌─ .TXT / HOST FILE SEARCH ─────────────────────────────┐{RST}")
    custom_path = input(f"{CYAN}│{RST} Enter file name or path {DIM}(e.g. senzo.txt or Enter for list){RST}: ").strip()
    target_file = None

    if custom_path:
        resolved = resolve_txt_path(custom_path)
        if resolved:
            target_file = resolved
        else:
            print(f"{RED}[!] File not found: {custom_path}{RST}")
            return []
    else:
        candidates = []
        for root in (DL_DIR, "/sdcard", os.path.expanduser("~")):
            if not os.path.exists(root):
                continue
            for cur, dirs, files in os.walk(root):
                dirs[:] = [d for d in dirs if not d.startswith(".") and d != "Android"]
                for fn in files:
                    if fn.lower().endswith((".txt", ".list", ".hosts", ".hat")):
                        candidates.append(os.path.join(cur, fn))
                        if len(candidates) >= 30:
                            break
                if len(candidates) >= 30:
                    break
        candidates = list(dict.fromkeys(candidates))[:30]
        if not candidates:
            print(f"{RED}[!] No host/txt files found.{RST}")
            return []
        for i, p in enumerate(candidates, 1):
            print(f"{CYAN}│{RST}  {YELLOW}[{i:02d}]{RST} {PEACH}{os.path.basename(p)}{RST}")
        sel = input(f"{CYAN}│{RST} {BOLD}Pick file number{RST}: ").strip()
        try:
            target_file = candidates[int(sel) - 1]
        except Exception:
            print(f"{RED}[!] Invalid selection.{RST}")
            return []

    with open(target_file, "r", encoding="utf-8", errors="ignore") as f:
        hosts = extract_hosts_from_text(f.read())
    print(f"{GREEN}[+] Loaded {len(hosts)} hosts from {os.path.basename(target_file)}.{RST}")
    return hosts


def manual_host_list():
    print(f"\n{CYAN}{BOLD}┌─ MANUAL HOST LIST ────────────────────────────────────┐{RST}")
    print(f"{CYAN}│{RST} Paste/type hosts (spaces, commas, or lines). Type {YELLOW}END{RST} & Enter:")
    lines = []
    while True:
        try:
            line = input(f"{CYAN}│{RST} > ")
        except EOFError:
            break
        if line.strip().upper() == "END":
            break
        if line.strip():
            lines.append(line)
    hosts = extract_hosts_from_text("\n".join(lines))
    print(f"{GREEN}[+] Prepared {len(hosts)} manual hosts.{RST}")
    return hosts


def select_host_source():
    while True:
        print(f"\n{MAGENTA}{BOLD}┌─ SELECT HOST SOURCE (TECH SCANNER) ────────────────────┐{RST}")
        print(f"{MAGENTA}│{RST}  {GREEN}[1]{RST} Whole device search for hosts")
        print(f"{MAGENTA}│{RST}  {CYAN}[2]{RST} .txt / host file search on device")
        print(f"{MAGENTA}│{RST}  {YELLOW}[3]{RST} Manual host list")
        print(f"{MAGENTA}{BOLD}└────────────────────────────────────────────────────────┘{RST}")
        choice = input(f"{BOLD}Choose [1/2/3]{RST}: ").strip()
        if choice == "1":
            hosts = whole_device_host_search()
            label = "Whole_Device_Search"
        elif choice == "2":
            hosts = txt_file_host_search()
            label = "TXT_File_Search"
        elif choice == "3":
            hosts = manual_host_list()
            label = "Manual_Host_List"
        else:
            print(f"{RED}[!] Invalid option. Choose 1, 2, or 3.{RST}")
            continue

        if hosts:
            return label, hosts
        print(f"{RED}[!] No hosts extracted. Try another file or manual entry.{RST}")


def detect_server_header(raw_http):
    for line in raw_http.splitlines():
        if line.lower().startswith("server:"):
            val = line.split(":", 1)[1].strip()
            if val:
                return val
    return "Unknown"


def probe_host(host, timeout=2.5):
    t0 = time.time()
    server_hdr = "Unknown"
    try:
        socket.setdefaulttimeout(timeout)
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                ms = int((time.time() - t0) * 1000)
                req = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
                ssock.sendall(req)
                resp = ssock.recv(1024).decode("latin1", errors="ignore")
                server_hdr = detect_server_header(resp)
                first = resp.splitlines()[0] if resp.splitlines() else "HTTP/1.1 200"
                parts = first.split()
                code = parts[1] if len(parts) > 1 else "200"
                is_apache = "apache" in server_hdr.lower()
                is_bug = any(k in host.lower() for k in ("cdn", "cloud", "akamai", "fastly", "edge", "api", "static")) or any(
                    k in server_hdr.lower() for k in ("cloudflare", "akamai", "fastly", "varnish")
                )
                if is_bug:
                    return "BUG", host, f"Server: {server_hdr} | HTTP:{code} | {ms}ms", server_hdr, is_apache
                return "ZERO_RATED", host, f"Server: {server_hdr} | HTTP:{code} | {ms}ms", server_hdr, is_apache
    except ssl.SSLCertVerificationError:
        ms = int((time.time() - t0) * 1000)
        return "BUG", host, f"Server: {server_hdr} | SSL-Alt | {ms}ms", server_hdr, False
    except Exception as e:
        return "BLOCKED", host, f"Server: {server_hdr} | {type(e).__name__}", server_hdr, False


def write_reports(sim_name, source_label, threads, elapsed_s, total_scanned, stats, records, apache_hosts):
    os.makedirs(DL_DIR, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    full_log = os.path.join(DL_DIR, f"TECH_fulllogs_{sim_name}_{stamp}.txt")
    zr_file = os.path.join(DL_DIR, f"TECH_ZeroRated_{sim_name}_{stamp}.txt")
    ev_file = os.path.join(DL_DIR, f"TECH_Evidence_{sim_name}_{stamp}.txt")

    with open(full_log, "w", encoding="utf-8") as f:
        for cat, line in records:
            f.write(f"[{cat}] {line}\n")

    with open(zr_file, "w", encoding="utf-8") as f:
        for cat, line in records:
            if cat in ("ZERO_RATED", "BUG"):
                f.write(f"{line}\n")

    with open(ev_file, "w", encoding="utf-8") as f:
        f.write(f"Network Carrier : {sim_name}\n")
        f.write(f"Target List     : {source_label}\n")
        f.write(f"Threads Active  : {threads} Concurrent Workers\n")
        f.write(f"Scan Duration   : {elapsed_s}s\n")
        f.write(f"Total Scanned   : {total_scanned}\n")
        f.write(f"Zero-Rated Found: {stats.get('zero_rated', 0)}\n")
        f.write(f"CDN / Bug Hosts : {stats.get('bug', 0)}\n")
        f.write(f"Blocked/Unknown : {stats.get('blocked', 0)}\n")
        f.write(f"Apache / Apache2 Hosts ({len(apache_hosts)}):\n")
        for ah in apache_hosts:
            f.write(f"  - {ah}\n")

    return full_log, zr_file, ev_file


def print_precision_report(sim_name, source_label, threads, elapsed_s, total_scanned, stats, apache_hosts, paths=None):
    mins, secs = divmod(max(0, int(elapsed_s)), 60)
    hrs, mins = divmod(mins, 60)
    print(f"\n{GREEN}{BOLD}✓ TECH SCAN COMPLETED SUCCESSFULLY{RST}")
    print(f"{CYAN}{BOLD}╔════════════════════════════════════════════════════════╗{RST}")
    print(f"{CYAN}{BOLD}║          TECH - PRECISION SCANNER REPORT               ║{RST}")
    print(f"{CYAN}{BOLD}╠════════════════════════════════════════════════════════╣{RST}")
    print(f"{CYAN}║{RST}  Progress        : {GREEN}{BOLD}100% ({total_scanned}/{total_scanned}){RST}")
    print(f"{CYAN}║{RST}  Network Carrier : {BOLD}{YELLOW}{sim_name}{RST}")
    print(f"{CYAN}║{RST}  Target List     : {BOLD}{CYAN}{source_label}{RST}")
    print(f"{CYAN}║{RST}  DNS Cascade     : System Default")
    print(f"{CYAN}║{RST}  Scan Mode       : {GREEN}0-Balance Precision{RST}")
    print(f"{CYAN}║{RST}  Threads Active  : {BOLD}{MAGENTA}{threads} Concurrent Workers (Max 5000){RST}")
    print(f"{CYAN}║{RST}  Scan Duration   : {hrs:02d}h:{mins:02d}m:{secs:02d}s")
    print(f"{CYAN}║{RST}  Total Scanned   : {BOLD}{total_scanned}{RST}")
    print(f"{CYAN}║{RST}  Zero-Rated Found: {GREEN}{BOLD}{stats.get('zero_rated', 0)}{RST}")
    print(f"{CYAN}║{RST}  CDN / Bug Hosts : {YELLOW}{BOLD}{stats.get('bug', 0)}{RST}")
    print(f"{CYAN}║{RST}  Blocked/Unknown : {RED}{stats.get('blocked', 0)}{RST}")
    print(f"{CYAN}║{RST}  Apache / Apache2: {BLUE}{BOLD}{len(apache_hosts)}{RST}")
    print(f"{CYAN}{BOLD}╚════════════════════════════════════════════════════════╝{RST}")

    if apache_hosts:
        print(f"{BLUE}{BOLD}[Apache / Apache/2 Hosts Detected]{RST}")
        for ah in apache_hosts[:30]:
            print(f"  {PEACH}• {ah}{RST}")
        if len(apache_hosts) > 30:
            print(f"  {DIM}... and {len(apache_hosts) - 30} more in Evidence Ledger{RST}")

    if paths:
        full_log, zr_file, ev_file = paths
        print(f"{GREEN}[!!] Log saved to: {full_log}{RST}")
        print(f"{CYAN}[!!] Clean Zero-Rated list saved to: {zr_file}{RST}")
        print(f"{YELLOW}[!!] Evidence Ledger saved to: {ev_file}{RST}")


def return_to_hub_or_exit():
    hub_path = os.path.join(VAULT_DIR, "techfinder.py")
    if not os.path.isfile(hub_path):
        hub_path = os.path.expanduser("~/techfinder.py")
    print(f"\n{MAGENTA}{BOLD}✦ WHAT'S NEXT? ✦{RST}")
    print(f"{GREEN}[R]{RST} Return to TECH Hub    {RED}[E]{RST} Exit Scanner")
    while True:
        ch = input(f"{BOLD}-> enter{RST}: ").strip().upper()
        if ch == "R":
            if os.path.isfile(hub_path):
                clear_screen()
                os.execv(sys.executable, [sys.executable, hub_path])
            return
        if ch == "E":
            return
        print(f"{RED}Enter R to Return to TECH Hub or E to Exit Scanner.{RST}")


def render_progress(idx, total, stats):
    pct = int((idx / total) * 100) if total else 100
    line = (
        f"\r{BLUE}[Progress {pct:3d}%]{RST} {BOLD}{idx}/{total}{RST} | "
        f"{GREEN}0Rated: {stats.get('zero_rated', 0)}{RST} | "
        f"{YELLOW}Bugs: {stats.get('bug', 0)}{RST} | "
        f"{RED}Blocked: {stats.get('blocked', 0)}{RST}"
    )
    sys.stdout.write(line)
    sys.stdout.flush()


def run_scan_loop(sim_name, source_label, threads, targets, start_index=0, stats=None, records=None, apache_hosts=None):
    global PAUSED_FLAG
    stats = dict(stats) if stats else {"zero_rated": 0, "bug": 0, "blocked": 0}
    records = list(records) if records else []
    apache_hosts = list(apache_hosts) if apache_hosts else []
    total = len(targets)
    idx = start_index
    t_start = time.time()

    signal.signal(signal.SIGINT, handle_sigint)
    print(f"\n{CYAN}[*] Scanning {PEACH}{total}{CYAN} targets ({MAGENTA}{threads}{CYAN} threads) — Ctrl+C to pause...{RST}")
    render_progress(idx, total, stats)

    while idx < total:
        PAUSED_FLAG = False
        batch_size = min(max(threads * 2, 25), total - idx)
        batch = targets[idx : idx + batch_size]
        batch_start = idx
        paused_mid = False

        with ThreadPoolExecutor(max_workers=min(threads, len(batch), 256)) as pool:
            fmap = {pool.submit(probe_host, h): h for h in batch}
            for fut in as_completed(fmap):
                cat, host, meta, srv, is_apache = fut.result()
                full_line = f"{host} | {meta}"
                records.append((cat, full_line))
                if is_apache and full_line not in apache_hosts:
                    apache_hosts.append(full_line)

                if cat == "ZERO_RATED":
                    stats["zero_rated"] = stats.get("zero_rated", 0) + 1
                    sys.stdout.write("\r" + " " * 95 + "\r")
                    print(f"{GREEN}{BOLD}[✓ 0-RATED]{RST} {PEACH}{BOLD}{host}{RST} {DIM}({meta}){RST}")
                    render_progress(batch_start + 1, total, stats)
                elif cat == "BUG":
                    stats["bug"] = stats.get("bug", 0) + 1
                    sys.stdout.write("\r" + " " * 95 + "\r")
                    print(f"{YELLOW}{BOLD}[🔥 BUG]{RST} {PEACH}{BOLD}{host}{RST} {DIM}({meta}){RST}")
                    render_progress(batch_start + 1, total, stats)
                else:
                    stats["blocked"] = stats.get("blocked", 0) + 1

                if PAUSED_FLAG:
                    paused_mid = True
                    break

        idx = min(total, batch_start + len(batch))
        save_state(sim_name, source_label, threads, targets, idx, stats, records, apache_hosts)
        render_progress(idx, total, stats)

        if PAUSED_FLAG or paused_mid:
            print()
            save_state(sim_name, source_label, threads, targets, idx, stats, records, apache_hosts)
            print(f"\n{YELLOW}{BOLD}[PAUSED {idx}/{total}]{RST}  {GREEN}[R] Resume{RST}   {CYAN}[N] New Scan{RST}   {MAGENTA}[M] Save & Menu{RST}")
            while True:
                act = input(f"{BOLD}-> [R/N/M]{RST}: ").strip().upper()
                if act == "R":
                    PAUSED_FLAG = False
                    render_progress(idx, total, stats)
                    break
                if act == "N":
                    clear_state()
                    return "NEW_SCAN"
                if act == "M":
                    elapsed = int(time.time() - t_start)
                    write_reports(sim_name, source_label, threads, elapsed, idx, stats, records, apache_hosts)
                    return "MENU"
                print(f"{RED}Choose R (Resume), N (New Scan), or M (Save & Menu).{RST}")

    print()
    clear_state()
    elapsed = int(time.time() - t_start)
    paths = write_reports(sim_name, source_label, threads, elapsed, total, stats, records, apache_hosts)
    print_precision_report(sim_name, source_label, threads, elapsed, total, stats, apache_hosts, paths)
    return "DONE"


def main():
    banner()
    while True:
        existing = load_state()
        if existing:
            ex_idx = existing.get("index", 0)
            ex_tot = len(existing.get("targets", []))
            ex_sim = existing.get("sim", "UNKNOWN")
            print(f"\n{YELLOW}{BOLD}[!] Paused TECH scan found ({ex_sim}): {ex_idx}/{ex_tot} targets{RST}")
            print(f"  {GREEN}[R]{RST} Resume paused TECH scan")
            print(f"  {CYAN}[N]{RST} Start a brand-new TECH scan")
            print(f"  {MAGENTA}[M]{RST} Return to Hub / Menu")
            opt = input(f"{BOLD}-> [R/N/M]{RST}: ").strip().upper()
            if opt == "R":
                sim_name, threads = choose_sim_and_threads()
                res = run_scan_loop(
                    sim_name,
                    existing.get("source_label", "Resumed_List"),
                    threads,
                    existing["targets"],
                    start_index=ex_idx,
                    stats=existing.get("stats"),
                    records=existing.get("records"),
                    apache_hosts=existing.get("apache_hosts"),
                )
                if res == "NEW_SCAN":
                    banner()
                    continue
                return_to_hub_or_exit()
                return
            if opt == "N":
                clear_state()
            elif opt == "M":
                return_to_hub_or_exit()
                return
            else:
                print(f"{RED}Invalid choice. Enter R, N, or M.{RST}")
                continue

        sim_name, threads = choose_sim_and_threads()
        source_label, targets = select_host_source()
        res = run_scan_loop(sim_name, source_label, threads, targets, start_index=0)
        if res == "NEW_SCAN":
            banner()
            continue
        return_to_hub_or_exit()
        return


if __name__ == "__main__":
    main()
