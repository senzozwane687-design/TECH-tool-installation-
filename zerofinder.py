#!/usr/bin/env python3
import json
import os
import signal
import socket
import ssl
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

VAULT_DIR = os.path.expanduser("~/.tf_vault")
STATE_FILE = os.path.join(VAULT_DIR, "zerofinder_scan_state.json")
RESULTS_DIR = os.path.expanduser("~/storage/downloads/ZeroFinder_Results")
PAUSED_FLAG = False

SEED_OFFLINE_HOSTS = [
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
]


def handle_sigint(signum, frame):
    global PAUSED_FLAG
    PAUSED_FLAG = True


def load_state():
    if not os.path.isfile(STATE_FILE):
        return None
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("targets"), list):
            return data
    except Exception:
        pass
    return None


def save_state(sim_name, mode, threads, targets, index, hits):
    os.makedirs(VAULT_DIR, exist_ok=True)
    payload = {
        "tool": "zerofinder",
        "sim": sim_name,
        "mode": mode,
        "threads": threads,
        "targets": targets,
        "index": index,
        "hits": hits,
        "updated_at": int(time.time()),
    }
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)


def clear_state():
    if os.path.isfile(STATE_FILE):
        os.remove(STATE_FILE)


def choose_sim_and_threads():
    print("\n=== ZERO FINDER ===")
    sim_name = input("Enter SIM / Link label (e.g. TELKOM-SIM2, CELLC): ").strip() or "DEFAULT-SIM"
    raw_t = input("Enter workers/threads [default 10, max 100]: ").strip()
    try:
        threads = max(1, min(100, int(raw_t))) if raw_t else 10
    except ValueError:
        threads = 10
    return sim_name, threads


def choose_mode():
    while True:
        print("\n=== SELECT ZERO FINDER MODE ===")
        print("[1] Data / Internet Host Discovery (queries crt.sh & HackerTarget for live internet hosts)")
        print("[2] 0MB Offline Probe (scans local/device/seed hosts with zero data usage)")
        choice = input("Choose [1/2]: ").strip()
        if choice == "1":
            return "DATA_INTERNET"
        if choice == "2":
            return "0MB_OFFLINE"
        print("[!] Invalid choice. Enter 1 or 2.")


def discover_internet_hosts():
    query_term = input("Enter domain keyword to discover on internet (e.g. .za, .co.za, gov.za, ac.za): ").strip()
    if not query_term:
        query_term = ".co.za"
    print(f"[*] Querying internet certificate/host sources for '{query_term}'...")
    discovered = set()

    # Source 1: crt.sh JSON
    try:
        q = urllib.parse.quote(f"%{query_term}%")
        url = f"https://crt.sh/?q={q}&output=json"
        req = urllib.request.Request(url, headers={"User-Agent": "TechFinder-ZeroFinder/3.0"})
        with urllib.request.urlopen(req, timeout=12) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
            rows = json.loads(raw)
            for item in rows[:2000]:
                name_val = item.get("name_value", "")
                for line in str(name_val).splitlines():
                    h = line.strip().lstrip("*.").lower()
                    if h and "." in h and " " not in h:
                        discovered.add(h)
    except Exception as e:
        print(f"[!] crt.sh lookup note: {e}")

    # Source 2: HackerTarget host search
    try:
        ht_url = f"https://api.hackertarget.com/hostsearch/?q={urllib.parse.quote(query_term)}"
        req = urllib.request.Request(ht_url, headers={"User-Agent": "TechFinder-ZeroFinder/3.0"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            text = resp.read().decode("utf-8", errors="ignore")
            for line in text.splitlines():
                parts = line.split(",")
                if parts and "." in parts[0]:
                    discovered.add(parts[0].strip().lower())
    except Exception as e:
        print(f"[!] HackerTarget lookup note: {e}")

    hosts = sorted(discovered)
    print(f"[+] Discovered {len(hosts)} internet hosts for '{query_term}'.")
    return hosts


def collect_0mb_offline_hosts():
    print("[*] Collecting 0MB offline hosts from device storage + built-in seed list...")
    hosts = list(SEED_OFFLINE_HOSTS)
    roots = ["/sdcard", os.path.expanduser("~/storage/downloads"), os.path.expanduser("~")]
    exts = (".txt", ".list", ".hosts")
    for root in roots:
        if not os.path.exists(root):
            continue
        for current_root, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if not d.startswith(".") and d not in ("Android", "proc", "sys")]
            for fn in files:
                if fn.lower().endswith(exts):
                    fp = os.path.join(current_root, fn)
                    try:
                        with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                            for line in f:
                                h = line.strip().replace("https://", "").replace("http://", "").split("/")[0].strip()
                                if h and not h.startswith("#") and "." in h:
                                    hosts.append(h)
                    except Exception:
                        continue
    deduped = list(dict.fromkeys(hosts))
    print(f"[+] Prepared {len(deduped)} hosts for 0MB offline probe.")
    return deduped


def probe_target(host, mode, timeout=3.0):
    try:
        socket.setdefaulttimeout(timeout)
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            if mode == "DATA_INTERNET":
                ctx = ssl.create_default_context()
                with ctx.wrap_socket(sock, server_hostname=host):
                    return True, f"SNI=True ({mode})"
            return True, f"TCP-443 OPEN ({mode})"
    except Exception as e:
        return False, str(e)


def save_hits(sim_name, mode, hits):
    if not hits:
        return None
    os.makedirs(RESULTS_DIR, exist_ok=True)
    out_file = os.path.join(RESULTS_DIR, f"zf_{mode}_{sim_name}_{int(time.time())}.txt")
    with open(out_file, "w", encoding="utf-8") as f:
        for h, info in hits:
            f.write(f"{h} | {info}\n")
    return out_file


def run_scan_loop(sim_name, mode, threads, targets, start_index=0, hits=None):
    global PAUSED_FLAG
    hits = list(hits) if hits else []
    total = len(targets)
    idx = start_index

    signal.signal(signal.SIGINT, handle_sigint)

    while idx < total:
        PAUSED_FLAG = False
        batch = targets[idx : idx + max(threads * 2, 10)]
        batch_start = idx
        aborted_mid_batch = False

        with ThreadPoolExecutor(max_workers=threads) as pool:
            future_map = {
                pool.submit(probe_target, h, mode): (batch_start + offset, h)
                for offset, h in enumerate(batch)
            }
            for fut in as_completed(future_map):
                pos, host = future_map[fut]
                ok, detail = fut.result()
                if ok:
                    hits.append((host, detail))
                    print(f"[✓ FREE/HIT] {host} ({detail})")
                if PAUSED_FLAG:
                    aborted_mid_batch = True
                    break

        idx = min(total, batch_start + len(batch))
        save_state(sim_name, mode, threads, targets, idx, hits)
        print(f"[Progress] {idx}/{total} | Hits: {len(hits)}")

        if PAUSED_FLAG or aborted_mid_batch:
            save_state(sim_name, mode, threads, targets, idx, hits)
            print(f"\n[PAUSED {idx}/{total}]  [R] Resume   [N] New Scan   [M] Save & Menu")
            while True:
                act = input("-> [R/N/M]: ").strip().upper()
                if act == "R":
                    PAUSED_FLAG = False
                    break
                if act == "N":
                    clear_state()
                    return "NEW_SCAN"
                if act == "M":
                    saved_path = save_hits(sim_name, mode, hits)
                    if saved_path:
                        print(f"[+] Hits saved to {saved_path}")
                    return "MENU"
                print("Choose R (Resume), N (New Scan), or M (Save & Menu).")

    clear_state()
    saved_path = save_hits(sim_name, mode, hits)
    print(f"\n[✓] ZERO FINDER [{mode}] finished: {len(hits)} hits out of {total} targets.")
    if saved_path:
        print(f"[+] Saved results: {saved_path}")
    return "DONE"


def main():
    while True:
        existing = load_state()
        if existing:
            ex_idx = existing.get("index", 0)
            ex_tot = len(existing.get("targets", []))
            ex_sim = existing.get("sim", "UNKNOWN")
            ex_mode = existing.get("mode", "0MB_OFFLINE")
            print(f"\n[!] Found paused ZERO FINDER scan ({ex_sim} | {ex_mode}): {ex_idx}/{ex_tot} targets")
            print("[R] Resume paused ZERO FINDER scan")
            print("[N] Start a brand-new ZERO FINDER scan (clears paused ZERO FINDER scan)")
            print("[Q] Quit")
            opt = input("-> [R/N/Q]: ").strip().upper()
            if opt == "R":
                sim_name, threads = choose_sim_and_threads()
                res = run_scan_loop(
                    sim_name,
                    ex_mode,
                    threads,
                    existing["targets"],
                    start_index=ex_idx,
                    hits=existing.get("hits", []),
                )
                if res == "NEW_SCAN":
                    continue
                return
            elif opt == "N":
                clear_state()
            elif opt == "Q":
                return
            else:
                print("Invalid choice.")
                continue

        sim_name, threads = choose_sim_and_threads()
        mode = choose_mode()
        targets = discover_internet_hosts() if mode == "DATA_INTERNET" else collect_0mb_offline_hosts()
        if not targets:
            print("[!] No targets found for this mode.")
            continue
        res = run_scan_loop(sim_name, mode, threads, targets, start_index=0, hits=[])
        if res == "NEW_SCAN":
            continue
        return


if __name__ == "__main__":
    main()
