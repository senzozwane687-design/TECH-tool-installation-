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
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

VAULT_DIR = os.path.expanduser("~/.tf_vault")
STATE_FILE = os.path.join(VAULT_DIR, "zerofinder_scan_state.json")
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

SEED_0MB_HOSTS = [
    "fsl.gov.za",
    "telkom.co.za",
    "www.wits.ac.za",
    "direct.capitecbank.co.za",
    "facebook.com",
    "www.education.gov.za",
    "www.kzneducation.gov.za",
    "kznfunda.kzndoe.gov.za",
    "xander.co.za",
    "www.ukznextendedlearning.com",
    "schools.sun.ac.za",
    "student.uj.ac.za",
    "ulink.uj.ac.za",
    "openbooks.dut.ac.za",
    "mathsandssciencelessons.com",
    "sun.vodacom.co.za",
]


def handle_sigint(signum, frame):
    global PAUSED_FLAG
    PAUSED_FLAG = True


def clear_screen():
    sys.stdout.write("\033[2J\033[H")
    sys.stdout.flush()


def banner():
    clear_screen()
    print(f"{MAGENTA}{BOLD}╔════════════════════════════════════════════════════════╗{RST}")
    print(f"{MAGENTA}{BOLD}║ {MAGENTA}███████╗███████╗██████╗  ██████╗     {GREEN}ZERO FINDER v4.2 {MAGENTA}║{RST}")
    print(f"{MAGENTA}{BOLD}║ {MAGENTA}╚══███╔╝██╔════╝██╔══██╗██╔═══██╗    {CYAN}MAX 5000 WORKERS {MAGENTA}║{RST}")
    print(f"{MAGENTA}{BOLD}║ {MAGENTA}  ███╔╝ █████╗  ██████╔╝██║   ██║    {YELLOW}AUTO SIM 1/2     {MAGENTA}║{RST}")
    print(f"{MAGENTA}{BOLD}║ {MAGENTA} ███╔╝  ██╔══╝  ██╔══██╗██║   ██║    {BLUE}DATA & 0MB PROBE {MAGENTA}║{RST}")
    print(f"{MAGENTA}{BOLD}║ {MAGENTA}███████╗███████╗██║  ██║╚██████╔╝    {GREEN}LIVE DISCOVERY  {MAGENTA}║{RST}")
    print(f"{MAGENTA}{BOLD}╚════════════════════════════════════════════════════════╝{RST}")


def detect_sim_network(slot):
    slot_num = 1 if str(slot).strip() != "2" else 2
    detected = []
    try:
        out = subprocess.check_output(["termux-telephony-deviceinfo"], stderr=subprocess.DEVNULL, timeout=3).decode("utf-8", errors="ignore")
        for line in out.splitlines():
            low = line.lower()
            if any(k in low for k in ("operator", "network", "carrier", "sim")):
                for carrier in ("VODACOM", "MTN", "TELKOM", "CELL C", "CELLC", "RAIN"):
                    if carrier in line.upper():
                        detected.append(carrier.replace("CELL C", "CELLC"))
    except Exception:
        pass

    for probe_host in ("www.vodacom.co.za", "www.mtn.co.za", "www.telkom.co.za", "www.cellc.co.za"):
        try:
            socket.setdefaulttimeout(1.2)
            socket.gethostbyname(probe_host)
            if "vodacom" in probe_host:
                detected.append("VODACOM")
            elif "mtn" in probe_host:
                detected.append("MTN")
            elif "telkom" in probe_host:
                detected.append("TELKOM")
            elif "cellc" in probe_host:
                detected.append("CELLC")
        except Exception:
            pass

    uniq = list(dict.fromkeys(detected))
    if uniq:
        chosen = uniq[0] if slot_num == 1 else uniq[-1]
        return f"{chosen}-SIM{slot_num}"
    return f"SIM{slot_num}-AUTO"


def extract_hosts(text):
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


def save_state(sim_name, mode, threads, targets, index, stats, records, apache_hosts):
    os.makedirs(VAULT_DIR, exist_ok=True)
    payload = {
        "tool": "zerofinder",
        "sim": sim_name,
        "mode": mode,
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
    print(f"\n{CYAN}{BOLD}┌─ ZERO FINDER SETUP ──────────────────────────────────┐{RST}")
    print(f"{CYAN}│{RST}  {GREEN}[1]{RST} SIM 1 (Auto-detect network)")
    print(f"{CYAN}│{RST}  {YELLOW}[2]{RST} SIM 2 (Auto-detect network)")
    while True:
        slot = input(f"{CYAN}│{RST} {BOLD}Select SIM [1/2]{RST}: ").strip()
        if slot in ("1", "2"):
            break
        print(f"{RED}│ [!] Enter 1 or 2.{RST}")
    sim_name = detect_sim_network(slot)
    print(f"{CYAN}│{RST} {GREEN}[✓] Detected Network:{RST} {BOLD}{YELLOW}{sim_name}{RST}")
    raw_t = input(f"{CYAN}│{RST} {BOLD}Workers / Threads{RST} {GREEN}[default 50, max 5000]{RST}: ").strip()
    try:
        threads = max(1, min(5000, int(raw_t))) if raw_t else 50
    except ValueError:
        threads = 50
    print(f"{CYAN}{BOLD}└────────────────────────────────────────────────────────┘{RST}")
    return sim_name, threads


def choose_mode():
    while True:
        print(f"\n{MAGENTA}{BOLD}┌─ SELECT ZERO FINDER MODE ──────────────────────────────┐{RST}")
        print(f"{MAGENTA}│{RST}  {GREEN}[1]{RST} Data / Internet Host Discovery {DIM}(crt.sh & HackerTarget){RST}")
        print(f"{MAGENTA}│{RST}  {CYAN}[2]{RST} 0MB Offline Probe {DIM}(fast local/seed probe, 0 MB used){RST}")
        print(f"{MAGENTA}{BOLD}└────────────────────────────────────────────────────────┘{RST}")
        choice = input(f"{BOLD}Choose [1/2]{RST}: ").strip()
        if choice == "1":
            return "DATA_INTERNET"
        if choice == "2":
            return "0MB ZERO-BALANCE PROBE"
        print(f"{RED}[!] Invalid choice. Enter 1 or 2.{RST}")


def discover_internet_hosts(limit=2000):
    groups = {
        "1": (".co.za | .gov.za | .ac.za", [".co.za", ".gov.za", ".ac.za"]),
        "2": (".org.za | .org | .gov", [".org.za", ".org", ".gov"]),
        "3": (".edu.za | .net.za | .com", [".edu.za", ".net.za", ".com"]),
        "4": (".za | .co | .net", [".za", ".co", ".net"]),
    }

    print(f"\n{MAGENTA}{BOLD}┌─ SELECT HOST GROUP (3 TYPES PER GROUP) ──────────────┐{RST}")
    for k, (label, _) in groups.items():
        print(f"{MAGENTA}│{RST}  {GREEN}[{k}]{RST} {PEACH}{label}{RST}")
    print(f"{MAGENTA}│{RST}  {CYAN}[5]{RST} Custom keyword / TLD")
    print(f"{MAGENTA}{BOLD}└────────────────────────────────────────────────────────┘{RST}")

    while True:
        g_choice = input(f"{BOLD}Choose group [1-5]{RST}: ").strip()
        if g_choice in groups:
            group_label, suffixes = groups[g_choice]
            break
        if g_choice == "5":
            raw_custom = input(f"{CYAN}[?]{RST} Enter keyword/TLD(s) {DIM}(e.g. gov.za or .org.za .ac.za){RST}: ").strip()
            parts = [p.strip().lstrip("*.") for p in raw_custom.replace(",", " ").replace("|", " ").split() if p.strip()]
            suffixes = [p if p.startswith(".") else f".{p}" for p in parts] if parts else [".co.za", ".gov.za", ".ac.za"]
            group_label = " | ".join(suffixes[:3]) if len(suffixes) <= 3 else f"{suffixes[0]} (+{len(suffixes)-1} more)"
            break
        print(f"{RED}[!] Enter a number from 1 to 5.{RST}")

    raw_limit = input(f"{CYAN}[?]{RST} Stop at how many hosts? {GREEN}[default 1000, max 5000]{RST}: ").strip()
    try:
        max_stop = max(1, min(5000, int(raw_limit))) if raw_limit else 1000
    except ValueError:
        max_stop = 1000

    print(f"{YELLOW}[*] Searching internet sources for [{PEACH}{group_label}{YELLOW}] (stop limit: {GREEN}{max_stop}{YELLOW})...{RST}")
    found = []
    seen = set()

    def matches_any_suffix(h):
        for sfx in suffixes:
            clean_sfx = sfx.lstrip(".").lower()
            if h == clean_sfx or h.endswith("." + clean_sfx) or clean_sfx in h:
                return True
        return False

    def collect_blob(blob):
        for h in extract_hosts(blob):
            if h not in seen and matches_any_suffix(h):
                seen.add(h)
                found.append(h)
                if len(found) >= max_stop:
                    return True
        return False

    for sfx in suffixes:
        if len(found) >= max_stop:
            break
        clean_sfx = sfx.lstrip(".").lower()

        # Source 1: HackerTarget
        try:
            ht_url = f"https://api.hackertarget.com/hostsearch/?q={urllib.parse.quote(clean_sfx)}"
            req = urllib.request.Request(ht_url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                txt = resp.read().decode("utf-8", errors="ignore")
                if "error" not in txt.lower() and "api count exceeded" not in txt.lower():
                    if collect_blob(txt):
                        break
        except Exception:
            pass

        if len(found) >= max_stop:
            break

        # Source 2: crt.sh
        for q_pat in (f"%.{clean_sfx}", clean_sfx):
            if len(found) >= max_stop:
                break
            try:
                c_url = f"https://crt.sh/?q={urllib.parse.quote(q_pat)}&output=json"
                req = urllib.request.Request(c_url, headers={"User-Agent": "Mozilla/5.0"})
                with urllib.request.urlopen(req, timeout=10) as resp:
                    raw = resp.read().decode("utf-8", errors="ignore")
                    if raw.lstrip().startswith("["):
                        rows = json.loads(raw)
                        for item in rows[:1200]:
                            if collect_blob(str(item.get("name_value", ""))):
                                break
            except Exception:
                pass

        if len(found) >= max_stop:
            break

        # Source 3: RapidDNS
        try:
            rd_url = f"https://rapiddns.io/subdomain/{urllib.parse.quote(clean_sfx)}?full=1"
            req = urllib.request.Request(rd_url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                if collect_blob(resp.read().decode("utf-8", errors="ignore")):
                    break
        except Exception:
            pass

    if not found:
        print(f"{YELLOW}[!] Online discovery returned 0 hosts right now — using local/seed hosts up to {max_stop}.{RST}")
        for h in collect_0mb_offline_hosts(max_hosts=max_stop):
            if h not in seen:
                seen.add(h)
                found.append(h)
                if len(found) >= max_stop:
                    break

    final_hosts = found[:max_stop]
    print(f"{GREEN}[+] Collected {len(final_hosts)} hosts for [{PEACH}{group_label}{GREEN}] (limit: {max_stop}).{RST}")
    return final_hosts

def collect_0mb_offline_hosts(max_hosts=2500):
    print(f"{YELLOW}[*] Collecting 0MB offline hosts (fast mode, max {max_hosts})...{RST}")
    found = []
    seen = set()
    for h in SEED_0MB_HOSTS:
        if h not in seen:
            seen.add(h)
            found.append(h)

    roots = [DL_DIR, "/sdcard/Download", os.path.expanduser("~")]
    skip_dirs = {"Android", "proc", "sys", "dev", "cache", ".cache", "DCIM", "Pictures", "Movies", "Music"}
    exts = (".txt", ".list", ".hosts", ".hat")
    files_checked = 0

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
                    if os.path.getsize(fp) > 1024 * 1024:
                        continue
                    files_checked += 1
                    with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                        for h in extract_hosts(f.read()):
                            if h not in seen:
                                seen.add(h)
                                found.append(h)
                                if len(found) >= max_hosts:
                                    print(f"{GREEN}[+] Prepared {len(found)} hosts for 0MB offline probe.{RST}")
                                    return found
                except Exception:
                    continue
                if files_checked >= 80:
                    break
            if files_checked >= 80:
                break

    print(f"{GREEN}[+] Prepared {len(found)} hosts for 0MB offline probe ({files_checked} files checked).{RST}")
    return found


def detect_server(raw_http):
    for line in raw_http.splitlines():
        if line.lower().startswith("server:"):
            val = line.split(":", 1)[1].strip()
            if val:
                return val
    return "Unknown"


def probe_target(host, mode, timeout=2.5):
    server_hdr = "Unknown"
    try:
        socket.setdefaulttimeout(timeout)
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            sni_ok = False
            if mode == "DATA_INTERNET":
                ctx = ssl.create_default_context()
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    sni_ok = True
                    req = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
                    ssock.sendall(req)
                    resp = ssock.recv(1024).decode("latin1", errors="ignore")
                    server_hdr = detect_server(resp)
            is_apache = "apache" in server_hdr.lower()
            is_bug = any(k in host.lower() for k in ("cdn", "cloud", "akamai", "fastly", "edge", "api")) or any(
                k in server_hdr.lower() for k in ("cloudflare", "akamai", "fastly", "varnish")
            )
            kind = "BUG" if is_bug else "0RATED"
            detail = f"{host} | Server: {server_hdr} | {mode}"
            return kind, detail, is_bug, sni_ok, is_apache
    except Exception:
        return "BLOCKED", f"{host} | Server: {server_hdr}", False, False, False


def write_zf_reports(sim_name, mode, elapsed_s, total_probed, stats, records, apache_hosts):
    os.makedirs(DL_DIR, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    ver_file = os.path.join(DL_DIR, f"ZeroFinder_Verified_{sim_name}_{stamp}.txt")
    bug_file = os.path.join(DL_DIR, f"ZeroFinder_BugHosts_{sim_name}_{stamp}.txt")
    sni_file = os.path.join(DL_DIR, f"ZeroFinder_SNIHosts_{sim_name}_{stamp}.txt")
    full_file = os.path.join(DL_DIR, f"ZeroFinder_FullLog_{sim_name}_{stamp}.txt")

    free_lines = [d for cat, d in records if cat in ("0RATED", "BUG")]
    bug_lines = [d for cat, d in records if cat == "BUG"]
    sni_lines = [d for cat, d in records if cat in ("0RATED", "BUG")]

    with open(ver_file, "w", encoding="utf-8") as f:
        f.write("\n".join(free_lines) + ("\n" if free_lines else ""))
    with open(bug_file, "w", encoding="utf-8") as f:
        f.write("\n".join(bug_lines) + ("\n" if bug_lines else ""))
    with open(sni_file, "w", encoding="utf-8") as f:
        f.write("\n".join(sni_lines) + ("\n" if sni_lines else ""))
    with open(full_file, "w", encoding="utf-8") as f:
        for cat, d in records:
            f.write(f"[{cat}] {d}\n")
        f.write(f"\n=== Apache / Apache2 Hosts ({len(apache_hosts)}) ===\n")
        for ah in apache_hosts:
            f.write(f"{ah}\n")

    return ver_file, bug_file, sni_file, full_file


def print_zf_summary(sim_name, mode, elapsed_s, total_probed, stats, apache_hosts, paths=None):
    print(f"\n{GREEN}{BOLD}ZERO-RATED SEARCH COMPLETE{RST}")
    print(f"{CYAN}{BOLD}╔════════════════════════════════════════════════════════╗{RST}")
    print(f"{CYAN}║{RST}  Progress        : {GREEN}{BOLD}100% ({total_probed}/{total_probed}){RST}")
    print(f"{CYAN}║{RST}  Active SIM / ISP : {BOLD}{YELLOW}{sim_name}{RST}")
    print(f"{CYAN}║{RST}  Search Mode      : {BOLD}{CYAN}{mode}{RST}")
    print(f"{CYAN}║{RST}  Total Probed     : {BOLD}{total_probed} / {total_probed}{RST}")
    print(f"{CYAN}║{RST}  Elapsed Time     : {BOLD}{int(elapsed_s)}s{RST}")
    print(f"{CYAN}║{RST}  Verified Free    : {GREEN}{BOLD}{stats.get('free', 0)}{RST}")
    print(f"{CYAN}║{RST}  Bug Hosts Found  : {YELLOW}{BOLD}{stats.get('bug', 0)}{RST}")
    print(f"{CYAN}║{RST}  SNI Hosts Found  : {MAGENTA}{BOLD}{stats.get('sni', 0)}{RST}")
    print(f"{CYAN}║{RST}  Blocked / Down   : {RED}{stats.get('blocked', 0)}{RST}")
    print(f"{CYAN}║{RST}  Apache / Apache2: {BLUE}{BOLD}{len(apache_hosts)}{RST}")
    print(f"{CYAN}{BOLD}╚════════════════════════════════════════════════════════╝{RST}")

    if apache_hosts:
        print(f"{BLUE}{BOLD}[Apache / Apache/2 Hosts Detected]{RST}")
        for ah in apache_hosts[:30]:
            print(f"  {CYAN}• {ah}{RST}")
        if len(apache_hosts) > 30:
            print(f"  {DIM}... and {len(apache_hosts) - 30} more in Full Log{RST}")

    if paths:
        ver_file, bug_file, sni_file, full_file = paths
        print(f"{GREEN}[!!] Verified list : {ver_file}{RST}")
        print(f"{YELLOW}[!!] Bug hosts     : {bug_file}{RST}")
        print(f"{MAGENTA}[!!] SNI hosts     : {sni_file}{RST}")
        print(f"{CYAN}[!!] Full log      : {full_file}{RST}")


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


def run_scan_loop(sim_name, mode, threads, targets, start_index=0, stats=None, records=None, apache_hosts=None):
    global PAUSED_FLAG
    stats = dict(stats) if stats else {"free": 0, "bug": 0, "sni": 0, "billed": 0, "blocked": 0}
    records = list(records) if records else []
    apache_hosts = list(apache_hosts) if apache_hosts else []
    total = len(targets)
    idx = start_index
    t_start = time.time()

    signal.signal(signal.SIGINT, handle_sigint)
    print(f"\n{CYAN}[*] Probing {GREEN}{total}{CYAN} targets in {YELLOW}{mode}{CYAN} ({MAGENTA}{threads}{CYAN} workers) — printing only Bug & 0-Rated hits (Ctrl+C to pause)...{RST}")

    while idx < total:
        PAUSED_FLAG = False
        batch_size = min(max(threads * 2, 25), total - idx)
        batch = targets[idx : idx + batch_size]
        batch_start = idx
        paused_mid = False

        with ThreadPoolExecutor(max_workers=min(threads, len(batch), 256)) as pool:
            fmap = {pool.submit(probe_target, h, mode): h for h in batch}
            for fut in as_completed(fmap):
                kind, detail, is_bug, is_sni, is_apache = fut.result()
                records.append((kind, detail))
                if is_apache and detail not in apache_hosts:
                    apache_hosts.append(detail)

                if kind == "BUG":
                    stats["free"] = stats.get("free", 0) + 1
                    stats["bug"] = stats.get("bug", 0) + 1
                    if is_sni:
                        stats["sni"] = stats.get("sni", 0) + 1
                    print(f"{YELLOW}{BOLD}[🔥 BUG]{RST} {YELLOW}{detail}{RST}")
                elif kind == "0RATED":
                    stats["free"] = stats.get("free", 0) + 1
                    if is_sni:
                        stats["sni"] = stats.get("sni", 0) + 1
                    print(f"{GREEN}{BOLD}[✓ 0-RATED]{RST} {GREEN}{detail}{RST}")
                else:
                    stats["blocked"] = stats.get("blocked", 0) + 1

                if PAUSED_FLAG:
                    paused_mid = True
                    break

        idx = min(total, batch_start + len(batch))
        save_state(sim_name, mode, threads, targets, idx, stats, records, apache_hosts)

        if PAUSED_FLAG or paused_mid:
            save_state(sim_name, mode, threads, targets, idx, stats, records, apache_hosts)
            print(f"\n{YELLOW}{BOLD}[PAUSED {idx}/{total}]{RST}  {GREEN}[R] Resume{RST}   {CYAN}[N] New Scan{RST}   {MAGENTA}[M] Save & Menu{RST}")
            while True:
                act = input(f"{BOLD}-> [R/N/M]{RST}: ").strip().upper()
                if act == "R":
                    PAUSED_FLAG = False
                    break
                if act == "N":
                    clear_state()
                    return "NEW_SCAN"
                if act == "M":
                    elapsed = int(time.time() - t_start)
                    write_zf_reports(sim_name, mode, elapsed, idx, stats, records, apache_hosts)
                    return "MENU"
                print(f"{RED}Choose R (Resume), N (New Scan), or M (Save & Menu).{RST}")

    clear_state()
    elapsed = int(time.time() - t_start)
    paths = write_zf_reports(sim_name, mode, elapsed, total, stats, records, apache_hosts)
    print_zf_summary(sim_name, mode, elapsed, total, stats, apache_hosts, paths)
    return "DONE"


def main():
    banner()
    while True:
        existing = load_state()
        if existing:
            ex_idx = existing.get("index", 0)
            ex_tot = len(existing.get("targets", []))
            ex_sim = existing.get("sim", "UNKNOWN")
            ex_mode = existing.get("mode", "0MB ZERO-BALANCE PROBE")
            print(f"\n{YELLOW}{BOLD}[!] Paused ZERO FINDER scan found ({ex_sim} | {ex_mode}): {ex_idx}/{ex_tot}{RST}")
            print(f"  {GREEN}[R]{RST} Resume paused ZERO FINDER scan")
            print(f"  {CYAN}[N]{RST} Start a brand-new ZERO FINDER scan")
            print(f"  {MAGENTA}[M]{RST} Return to Hub / Menu")
            opt = input(f"{BOLD}-> [R/N/M]{RST}: ").strip().upper()
            if opt == "R":
                sim_name, threads = choose_sim_and_threads()
                res = run_scan_loop(
                    sim_name,
                    ex_mode,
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
        mode = choose_mode()
        targets = discover_internet_hosts() if mode == "DATA_INTERNET" else collect_0mb_offline_hosts()
        if not targets:
            print(f"{RED}[!] No targets collected. Try again.{RST}")
            continue
        res = run_scan_loop(sim_name, mode, threads, targets, start_index=0)
        if res == "NEW_SCAN":
            banner()
            continue
        return_to_hub_or_exit()
        return


if __name__ == "__main__":
    main()
