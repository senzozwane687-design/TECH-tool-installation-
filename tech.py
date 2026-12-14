#!/usr/bin/env python3
import json
import os
import signal
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

VAULT_DIR = os.path.expanduser("~/.tf_vault")
STATE_FILE = os.path.join(VAULT_DIR, "tech_scan_state.json")
RESULTS_DIR = os.path.expanduser("~/storage/downloads/TechFinder_Results")
PAUSED_FLAG = False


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


def save_state(sim_name, threads, targets, index, hits):
    os.makedirs(VAULT_DIR, exist_ok=True)
    payload = {
        "tool": "tech",
        "sim": sim_name,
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
    print("\n=== TECH HOST SCANNER ===")
    sim_name = input("Enter SIM / Network label (e.g. TELKOM-SIM2, VODACOM): ").strip() or "DEFAULT-SIM"
    raw_t = input("Enter threads [default 15, max 100]: ").strip()
    try:
        threads = max(1, min(100, int(raw_t))) if raw_t else 15
    except ValueError:
        threads = 15
    return sim_name, threads


def whole_device_host_search():
    print("[*] Scanning device storage for host lists (.txt, .list, .hosts, .conf)...")
    roots = [
        "/sdcard",
        os.path.expanduser("~/storage/downloads"),
        os.path.expanduser("~/storage/shared"),
        os.path.expanduser("~"),
    ]
    found_hosts = []
    exts = (".txt", ".list", ".hosts", ".conf", ".csv", ".log")
    for root in roots:
        if not os.path.exists(root):
            continue
        for current_root, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if not d.startswith(".") and d not in ("Android", "proc", "sys")]
            for fname in files:
                if fname.lower().endswith(exts):
                    fpath = os.path.join(current_root, fname)
                    try:
                        with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                            for line in f:
                                token = line.strip().split(",")[0].split()[0] if line.strip() else ""
                                token = token.replace("https://", "").replace("http://", "").split("/")[0].strip()
                                if token and not token.startswith("#") and "." in token and len(token) < 120:
                                    found_hosts.append(token)
                    except Exception:
                        continue
    deduped = list(dict.fromkeys(found_hosts))
    print(f"[+] Whole-device search found {len(deduped)} unique candidate hosts.")
    return deduped


def txt_file_host_search():
    print("\n=== .TXT FILE SEARCH ON DEVICE ===")
    custom_path = input("Enter full path to .txt file (or press Enter to browse recent .txt files): ").strip()
    candidates = []
    if custom_path:
        if os.path.isfile(custom_path):
            candidates = [custom_path]
        else:
            print("[!] File not found at that path.")
            return []
    else:
        search_roots = ["/sdcard", os.path.expanduser("~/storage/downloads"), os.path.expanduser("~")]
        for root in search_roots:
            if not os.path.exists(root):
                continue
            for r, _, files in os.walk(root):
                for fn in files:
                    if fn.lower().endswith(".txt"):
                        candidates.append(os.path.join(r, fn))
                if len(candidates) >= 25:
                    break
        candidates = list(dict.fromkeys(candidates))[:25]
        if not candidates:
            print("[!] No .txt files found.")
            return []
        for idx, p in enumerate(candidates, 1):
            print(f"  [{idx}] {p}")
        sel = input("Pick file number: ").strip()
        try:
            chosen = candidates[int(sel) - 1]
        except Exception:
            print("[!] Invalid selection.")
            return []
        candidates = [chosen]

    hosts = []
    with open(candidates[0], "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            h = line.strip().replace("https://", "").replace("http://", "").split("/")[0].strip()
            if h and not h.startswith("#") and "." in h:
                hosts.append(h)
    deduped = list(dict.fromkeys(hosts))
    print(f"[+] Loaded {len(deduped)} hosts from {candidates[0]}.")
    return deduped


def manual_host_list():
    print("\n=== MANUAL HOST LIST ===")
    print("Paste or type hosts separated by spaces, commas, or new lines. Type END on a blank line to finish:")
    lines = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if line.strip().upper() == "END":
            break
        lines.append(line)
    raw = "\n".join(lines).replace(",", " ")
    hosts = []
    for tok in raw.split():
        h = tok.strip().replace("https://", "").replace("http://", "").split("/")[0].strip()
        if h and "." in h:
            hosts.append(h)
    deduped = list(dict.fromkeys(hosts))
    print(f"[+] Prepared {len(deduped)} manual hosts.")
    return deduped


def select_host_source():
    while True:
        print("\n=== SELECT HOST SOURCE FOR TECH ===")
        print("[1] Whole device search for hosts")
        print("[2] .txt file search on device")
        print("[3] Manual host list")
        choice = input("Choose [1/2/3]: ").strip()
        if choice == "1":
            hosts = whole_device_host_search()
        elif choice == "2":
            hosts = txt_file_host_search()
        elif choice == "3":
            hosts = manual_host_list()
        else:
            print("[!] Invalid choice. Enter 1, 2, or 3.")
            continue

        if hosts:
            return hosts
        print("[!] No hosts collected. Try another source or re-enter.")


def probe_host(host, timeout=3.0):
    try:
        socket.setdefaulttimeout(timeout)
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                cn = ""
                if cert and "subject" in cert:
                    for tup in cert["subject"]:
                        for k, v in tup:
                            if k == "commonName":
                                cn = v
                return True, f"TLS-443 OK ({cn or host})"
    except Exception as e:
        return False, str(e)


def save_hits(sim_name, hits):
    if not hits:
        return None
    os.makedirs(RESULTS_DIR, exist_ok=True)
    out_file = os.path.join(RESULTS_DIR, f"tech_hits_{sim_name}_{int(time.time())}.txt")
    with open(out_file, "w", encoding="utf-8") as f:
        for h, info in hits:
            f.write(f"{h} | {info}\n")
    return out_file


def run_scan_loop(sim_name, threads, targets, start_index=0, hits=None):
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
            future_map = {pool.submit(probe_host, h): (batch_start + offset, h) for offset, h in enumerate(batch)}
            for fut in as_completed(future_map):
                pos, host = future_map[fut]
                ok, detail = fut.result()
                if ok:
                    hits.append((host, detail))
                    print(f"[✓ HIT] {host} -> {detail}")
                if PAUSED_FLAG:
                    aborted_mid_batch = True
                    break

        idx = min(total, batch_start + len(batch))
        save_state(sim_name, threads, targets, idx, hits)
        print(f"[Progress] {idx}/{total} | Hits: {len(hits)}")

        if PAUSED_FLAG or aborted_mid_batch:
            save_state(sim_name, threads, targets, idx, hits)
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
                    saved_path = save_hits(sim_name, hits)
                    if saved_path:
                        print(f"[+] Hits saved to {saved_path}")
                    return "MENU"
                print("Choose R (Resume), N (New Scan), or M (Save & Menu).")

    clear_state()
    saved_path = save_hits(sim_name, hits)
    print(f"\n[✓] TECH scan finished: {len(hits)} hits out of {total} targets.")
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
            print(f"\n[!] Found paused TECH scan ({ex_sim}): {ex_idx}/{ex_tot} targets")
            print("[R] Resume paused TECH scan")
            print("[N] Start a brand-new TECH scan (clears paused TECH scan)")
            print("[Q] Quit")
            opt = input("-> [R/N/Q]: ").strip().upper()
            if opt == "R":
                sim_name, threads = choose_sim_and_threads()
                res = run_scan_loop(
                    sim_name,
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
        targets = select_host_source()
        res = run_scan_loop(sim_name, threads, targets, start_index=0, hits=[])
        if res == "NEW_SCAN":
            continue
        return


if __name__ == "__main__":
    main()
