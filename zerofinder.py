#!/usr/bin/env python3
import os, sys, time, socket, ssl, threading, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed

sys.path.insert(0, os.path.expanduser("~"))
from sim_helper import detect_sims

R, B, NB, G, P, O, W, X = "\033[91m","\033[96m","\033[38;5;195m","\033[92m","\033[95m","\033[38;5;208m","\033[97m","\033[0m"
SEEDS = [
    "cansa.org.za","www.cansa.org.za","fsl.gov.za","www.kznhealth.gov.za",
    "www.gov.za","www.sars.gov.za","www.sanbi.org","www.up.ac.za",
    "www.uct.ac.za","www.wits.ac.za","www.capetown.gov.za","myvodacom.vodacom.co.za",
    "mtn.co.za","telkom.co.za","cellc.co.za","cloudflare.com"
]
PORTAL_WORDS = ("captive","portal","login","hotspot","fup","out-of-bundle","buy bundle")

def dots():
    print(f" {R}·{O}·{P}·{G}·{B}·{NB}·{W}·{NB}·{B}·{G}·{P}·{O}·{R}·{X}")

def zf_banner(carrier="DETECTING", mode="READY"):
    os.system("clear")
    print(f"""{P}\033[1m
  ███████╗███████╗██████╗  ██████╗
  ╚══███╔╝██╔════╝██╔══██╗██╔═══██╗
    ███╔╝ █████╗  ██████╔╝██║   ██║
   ███╔╝  ██╔══╝  ██╔══██╗██║   ██║
  ███████╗███████╗██║  ██║╚██████╔╝
  ╚══════╝╚══════╝╚═╝  ╚═╝ ╚═════╝ {G}
  ███████╗██╗███╗   ██╗██████╗ ███████╗██████╗
  ██╔════╝██║████╗  ██║██╔══██╗██╔════╝██╔══██╗
  █████╗  ██║██╔██╗ ██║██║  ██║█████╗  ██████╔╝
  ██╔══╝  ██║██║╚██╗██║██║  ██║██╔══╝  ██╔══██╗
  ██║     ██║██║ ╚████║██████╔╝███████╗██║  ██║
  ╚═╝     ╚═╝╚═╝  ╚═══╝╚═════╝ ╚══════╝╚═╝  ╚═╝{X}""")
    dots()
    print(f"{B}┌──────────────────────────────────────────────┐{X}")
    print(f"{B}│{X} {G}\033[1mZERO-FINDER v3.0\033[0m {W}• {P}Mfo Kah Zee{X}          {B}│{X}")
    print(f"{B}│{X} {O}Link:{X} {NB}{carrier[:40]:<40}{X}{B}│{X}")
    print(f"{B}│{X} {O}Mode:{X} {G}{mode[:40]:<40}{X}{B}│{X}")
    print(f"{B}└──────────────────────────────────────────────┘{X}")
    dots()

def has_data():
    for u in ("http://cp.cloudflare.com/generate_204", "https://1.1.1.1/cdn-cgi/trace"):
        try:
            req = urllib.request.Request(u, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=3.0) as r:
                body = r.read(512).decode("utf-8", errors="ignore").lower()
                if r.getcode() in (200, 204) and not any(w in body for w in PORTAL_WORDS):
                    return True
        except Exception:
            pass
    return False

def zf_probe(host, timeout=3.0):
    h = host.strip().lower().replace("https://","").replace("http://","").split("/")[0]
    if not h or "." not in h:
        return None
    sni = False
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((h, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=h):
                sni = True
    except Exception:
        sni = False

    code, srv, body = None, "", ""
    try:
        req = urllib.request.Request(f"http://{h}/", headers={"Host": h, "User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            code = r.getcode()
            srv = (r.headers.get("Server") or "")[:22]
            body = r.read(600).decode("utf-8", errors="ignore").lower()
    except urllib.error.HTTPError as e:
        code = e.code
        srv = (e.headers.get("Server") or "")[:22] if e.headers else ""
    except Exception:
        pass

    if not sni and code is None:
        return ("BLK", h, "No Response")
    if any(w in body for w in PORTAL_WORDS):
        return ("PORTAL", h, f"Portal {code}")
    if "apache" in (srv + body).lower():
        return ("APACHE", h, srv or f"HTTP {code}")
    if any(k in (srv + body).lower() for k in ("cloudflare","akamai","fastly","cdn")):
        return ("BUG", h, srv or f"HTTP {code}")
    if sni or code in (200, 204, 301, 302, 403):
        return ("FREE", h, srv or f"SNI={sni} HTTP={code}")
    return ("BLK", h, "Filtered")

def load_targets():
    items = list(SEEDS)
    dl = os.path.expanduser("~/storage/downloads")
    if os.path.isdir(dl):
        for root, _, files in os.walk(dl):
            for fn in files:
                if fn.lower().endswith(".txt"):
                    try:
                        with open(os.path.join(root, fn), "r", encoding="utf-8", errors="ignore") as f:
                            for line in f:
                                tok = line.strip().split()[0] if line.strip() else ""
                                if "." in tok and not tok.startswith("#"):
                                    items.append(tok.lower())
                    except Exception:
                        pass
            if len(items) > 30000:
                break
    return list(dict.fromkeys(items))

def save_report(carrier, mode, hits):
    d = os.path.expanduser("~/storage/downloads/ZeroFinder_Results")
    os.makedirs(d, exist_ok=True)
    fp = os.path.join(d, f"zerofinder_{carrier}_{time.strftime('%Y%m%d_%H%M%S')}.txt")
    with open(fp, "w", encoding="utf-8") as f:
        f.write(f"ZERO-FINDER v3.0 | {carrier} | {mode}\n" + "=" * 54 + "\n")
        for t, h, info in hits:
            f.write(f"[{t}] {h} -> {info}\n")
    return fp

def run_zf(carrier, mode, targets, threads):
    lock = threading.Lock()
    stop_scan = False
    scanned = 0
    hits = []
    st = {"FREE": 0, "BUG": 0, "APACHE": 0, "BLK": 0}
    total = len(targets)
    zf_banner(carrier, f"{mode} • {threads}T")
    print(f" {G}[✓]{X} Targets: {NB}\033[1m{total}\033[0m | Workers: {NB}\033[1m{threads}\033[0m (Cap 5000)")
    print(f" {O}[i]{X} {NB}Ctrl+C{X} -> {G}[R] Resume{X} or {P}[M] Save & Menu{X}\n")

    pos = 0
    while pos < total and not stop_scan:
        batch = targets[pos:pos + max(threads * 2, 200)]
        pos += len(batch)
        try:
            with ThreadPoolExecutor(max_workers=min(threads, len(batch) or 1)) as ex:
                futs = [ex.submit(zf_probe, h) for h in batch]
                for fut in as_completed(futs):
                    res = fut.result()
                    with lock:
                        scanned += 1
                        if res:
                            tag, h, info = res
                            if tag == "FREE":
                                st["FREE"] += 1
                                hits.append(res)
                                sys.stdout.write(f"\r\033[K {G}\033[1m[✓ FREE  ]\033[0m {B}{h}{X} {O}({info}){X}\n")
                            elif tag == "BUG":
                                st["BUG"] += 1
                                hits.append(res)
                                sys.stdout.write(f"\r\033[K {P}\033[1m[★ BUG   ]\033[0m {B}{h}{X} {O}({info}){X}\n")
                            elif tag == "APACHE":
                                st["APACHE"] += 1
                                hits.append(res)
                                sys.stdout.write(f"\r\033[K {O}\033[1m[⚡ APACHE]\033[0m {B}{h}{X} {G}({info}){X}\n")
                            else:
                                st["BLK"] += 1
                        sys.stdout.write(
                            f"\r\033[K {B}[{NB}{scanned}/{total}{B}]{X} "
                            f"{G}Free:{NB}{st['FREE']}{X} {P}Bug:{NB}{st['BUG']}{X} "
                            f"{O}Apc:{NB}{st['APACHE']}{X} {R}Blk:{NB}{st['BLK']}{X}"
                        )
                        sys.stdout.flush()
        except KeyboardInterrupt:
            print(f"\n\n {O}[PAUSED {NB}{scanned}/{total}{O}] {G}[R]{X} Resume  {P}[M]{X} Save & Menu")
            if input(f" {O}-> [R/M]: {X}").strip().lower() == "m":
                stop_scan = True

    print("\n"); dots()
    fp = save_report(carrier, mode, hits)
    print(f" {G}\033[1mDONE\033[0m | Log: {NB}{fp}{X}")
    print(f" {G}Free:{NB}{st['FREE']}{X} | {P}Bug:{NB}{st['BUG']}{X} | {O}Apache:{NB}{st['APACHE']}{X} | {R}Blk:{NB}{st['BLK']}{X}")
    dots()
    return input(f"\n {O}-> {NB}[N]{G} Again  {NB}[M/E]{R} Menu{X}: ").strip().lower() == "n"

def main():
    while True:
        det, slots = detect_sims()
        d_idx = str(slots.index(det) + 1) if det in slots else "1"
        zf_banner(det, "CONFIG")
        print(f"{B}┌─────────────── SIM & THREAD SETUP ───────────────┐{X}")
        print(f"{B}│{X} {O}Active:{X} {G}\033[1m{det:<40}\033[0m{B}│{X}")
        for i, s in enumerate(slots, 1):
            print(f"{B}│{X}  {NB}\033[1m[{i}]\033[0m {G}{s:<43}{X}{B}│{X}")
        print(f"{B}│{X}  {NB}\033[1m[C]\033[0m {O}Custom Carrier   {NB}[M]\033[0m {R}Hub Menu{X}        {B}│{X}")
        print(f"{B}└──────────────────────────────────────────────────┘{X}")
        sp = input(f" {O}-> SIM {NB}[{d_idx}]{O} or {NB}[M]{O}: {X}").strip().lower() or d_idx
        if sp in ("m", "e"): return
        carrier = slots[int(sp)-1] if (sp.isdigit() and 1 <= int(sp) <= len(slots)) else ((input(f" {P}[?]{X} Carrier: ").strip().upper() or det) if sp == "c" else sp.upper())

        tr = input(f" {O}-> Threads {NB}[500, max 5000]{O} or {NB}[M]{O}: {X}").strip().lower()
        if tr in ("m", "e"): return
        try: threads = max(10, min(5000, int(tr))) if tr else 500
        except ValueError: threads = 500

        mode = "MULTI-TLD ONLINE" if has_data() else "0MB OFFLINE PROBE"
        if not run_zf(carrier, mode, load_targets(), threads):
            return

if __name__ == "__main__":
    main()
