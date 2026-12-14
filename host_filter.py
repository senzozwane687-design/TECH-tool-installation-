#!/usr/bin/env python3
import glob
import os
import re

DL_DIR = os.path.expanduser("~/storage/downloads")
RST = "\033[0m"
BOLD = "\033[1m"
CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
PEACH = "\033[38;5;216m"
RED = "\033[91m"

HOST_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])\.)+[a-zA-Z]{2,24}\b")


def list_result_files():
    files = sorted(
        glob.glob(os.path.join(DL_DIR, "*Finder_*.txt")) + glob.glob(os.path.join(DL_DIR, "TECH_*.txt")),
        key=os.path.getmtime,
        reverse=True,
    )[:20]
    return files


def main():
    files = list_result_files()
    if not files:
        print(f"{RED}[!] No scan result .txt files found in Downloads.{RST}")
        return

    print(f"\n{CYAN}{BOLD}=== FILTER & EXPORT SCAN RESULTS ==={RST}")
    for i, fp in enumerate(files, 1):
        print(f"  {YELLOW}[{i:02d}]{RST} {PEACH}{os.path.basename(fp)}{RST}")

    try:
        idx = int(input(f"{BOLD}Pick result file [1-{len(files)}]{RST}: ").strip()) - 1
        src_path = files[idx]
    except Exception:
        print(f"{RED}[!] Invalid selection.{RST}")
        return

    print(f"\n{GREEN}[1]{RST} Apache / Apache/2 hosts only")
    print(f"{YELLOW}[2]{RST} Bug / CDN hosts only")
    print(f"{CYAN}[3]{RST} Filter by keyword/TLD (e.g. gov.za, ac.za, co.za)")
    mode = input(f"{BOLD}Choose filter [1-3]{RST}: ").strip()

    kw = ""
    if mode == "3":
        kw = input(f"{CYAN}Enter keyword or TLD{RST}: ").strip().lower()

    with open(src_path, "r", encoding="utf-8", errors="ignore") as f:
        lines = f.read().splitlines()

    matched = []
    seen = set()
    for ln in lines:
        low = ln.lower()
        if mode == "1" and "apache" not in low:
            continue
        if mode == "2" and ("bug" not in low and "cdn" not in low and "cloudflare" not in low):
            continue
        if mode == "3" and kw and kw not in low:
            continue

        hosts = HOST_RE.findall(ln)
        host = hosts[0].lower() if hosts else ""
        if host and host not in seen:
            seen.add(host)
            matched.append(host)

    out_name = f"Filtered_{mode}_{os.path.basename(src_path)}"
    out_path = os.path.join(DL_DIR, out_name)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(matched) + ("\n" if matched else ""))

    print(f"{GREEN}[✓] Exported {len(matched)} clean hosts to {PEACH}{out_name}{RST}")


if __name__ == "__main__":
    main()
