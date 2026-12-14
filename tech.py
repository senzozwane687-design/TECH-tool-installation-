#!/usr/bin/env python3
import os, sys, time, socket, ssl, threading, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed

sys.path.insert(0, os.path.expanduser("~"))
from sim_helper import detect_sims

R, B, NB, G, P, O, W, X = "\033[91m","\033[96m","\033[38;5;195m","\033[92m","\033[95m","\033[38;5;208m","\033[97m","\033[0m"
SEEDS = [
    "www.cansa.org.za","cansa.org.za","fsl.gov.za","www.kznhealth.gov.za",
    "www.gov.za","myvodacom.vodacom.co.za","www.mtn.co.za","www.telkom.co.za",
    "www.cellc.co.za","cloudflare.com","1.1.1.1","www.google.com",
    "whatsapp.com","web.whatsapp.com","zoom.us","teams.microsoft.com"
]
PORTAL_WORDS = ("captive","portal","login","hotspot","fup","out-of-bundle","buy bundle")

def dots():
    print(f" {R}·{O}·{P}·{G}·{B}·{NB}·{W}·{NB}·{B}·{G}·{P}·{O}·{R}·{X}")

def banner(carrier="DETECTING", mode="READY"):
    os.system("clear")
    print(f"""{G}\033[1m
  ████████╗███████╗ ██████╗██╗  ██╗
  ╚══██╔══╝██╔════╝██╔════╝██║  ██║
     ██║   █████╗  ██║     ███████║
     ██║   ██╔══╝  ██║     ██╔══██║
     ██║   ███████╗╚██████╗██║  ██║
     ╚═╝   ╚══════╝ ╚═════╝╚═╝  ╚═╝{X}""")
    dots()
    print(f"{B}┌──────────────────────────────────────────────┐{X}")
    print(f"{B}│{X} {P}\033[1mTECH PRECISION v3.0\033[0m {W}• {G}Mfo Kah Zee{X}       {B}│{X}")
    print(f"{B}│{X} {O}Link:{X} {NB}{carrier[:40]:<40}{X}{B}│{X}")
    print(f"{B}│{X} {O}Mode:{X} {G}{mode[:40]:<40}{X}{B}│{X}")
    print(f"{B}└──────────────────────────────────────────────┘{X}")
    dots()

def net_online():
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

def precision_probe(host, timeout=3.0):
    h = host.strip().lower().replace("https://","").replace("http://","").split("/")[0]
    if not h or "." not in h:
        return None
    sni_ok, cipher_tag = False, ""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((h, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=h) as ss:
                sni_ok = True
                c = ss.cipher()
                if c:
                    cipher_tag = f"{c[1]}/{c[0]}"
    except Exception:
        sni_ok = False

    code, srv, via, snip = None, "", "", ""
    try:
        req = urllib.request.Request(f"http://{h}/", headers={"Host": h, "User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            code = r.getcode()
            srv = (r.headers.get("Server") or "")[:22]
            via = (r.headers.get("Via") or "")[:22]
            snip = r.read(600).decode("utf-8", errors="ignore").lower()
    except urllib.error.HTTPError as e:
        code = e.code
        srv = (e.headers.get("Server") or "")[:22] if e.headers else ""
    except Exception:
        pass

    if not sni_ok and code is None:
        return ("BLK", h, "No TLS/HTTP")
    if any(w in snip for w in PORTAL_WORDS):
        return ("PORTAL", h, f"HTTP {code}")
    meta = " ".join(x for x in (srv, via, cipher_tag) if x).strip()
    if any(k in (srv + via + snip).lower() for k in ("cloudflare","akamai","fastly","varnish","envoy","cdn")):
        return ("BUG/CDN", h, meta or f"HTTP {code}")
    if sni_ok and code in (200, 204, 301, 302, 403):
        return ("0RATED", h, meta or f"SNI+HTTP {code}")
    if sni_ok:
        return ("SNI", h, meta or "TLS 443 OK")
    return ("PROBE", h, f"HTTP {code}")

def gather_hosts():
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
            if len(items) > 25000:
                break
    return list(dict.fromkeys(items))

def save_log(carrier, mode, hits):
    d = os.path.expanduser("~/storage/downloads/TECH_Results")
    os.makedirs(d, exist_ok=True)
    fp = os.path.join(d, f"tech_{carrier}_{time.strftime('%Y%m%d_%H%M%S')}.txt")
    with open(fp, "w", encoding="utf-8") as f:
        f.write(f"TECH PRECISION v3.0 | {carrier} | {mode}\n" + "=" * 54 + "\n")
        for k, h, info in hits:
            f.write(f"[{k}] {h} -> {info}\n")
    return fp

def execute_scan(carrier, mode, hosts, threads):
    lock = threading.Lock()
    done_flag = False
    scanned = 0
    hits = []
    cnt = {"BUG/CDN": 0, "0RATED": 0, "SNI": 0, "BLK": 0}
    total = len(hosts)
    banner(carrier, f"{mode} • {threads}T")
    print(f" {B}[*]{X} Targets: {NB}\033[1m{total}\033[0m | Workers: {NB}\033[1m{threads}\033[0m (Cap 5000)")
    print(f" {O}[i]{X} {NB}Ctrl+C{X} -> {G}[R] Resume{X} or {P}[M] Save & Menu{X}\n")

    pos = 0
    while pos < total and not done_flag:
        batch = hosts[pos:pos + max(threads * 2, 200)]
        pos += len(batch)
        try:
            with ThreadPoolExecutor(max_workers=min(threads, len(batch) or 1)) as ex:
                futs = [ex.submit(precision_probe, h) for h in batch]
                for fut in as_completed(futs):
                    res = fut.result()
                    with lock:
                        scanned += 1
                        if res:
                            kind, h, info = res
                            if kind == "BUG/CDN":
                                cnt["BUG/CDN"] += 1
                                hits.append(res)
                                sys.stdout.write(f"\r\033[K {P}\033[1m[★ BUG/CDN]\033[0m {B}{h}{X} {O}({info}){X}\n")
                            elif kind == "0RATED":
                                cnt["0RATED"] += 1
                                hits.append(res)
                                sys.stdout.write(f"\r\033[K {G}\033[1m[✓ 0RATED ]\033[0m {B}{h}{X} {O}({info}){X}\n")
                            elif kind in ("SNI", "PROBE"):
                                cnt["SNI"] += 1
                                hits.append(res)
                                sys.stdout.write(f"\r\033[K {B}[• {kind:<6}]{X} {NB}{h}{X} {O}({info}){X}\n")
                            else:
                                cnt["BLK"] += 1
                        sys.stdout.write(
                            f"\r\033[K {B}[{NB}{scanned}/{total}{B}]{X} "
                            f"{G}0R:{NB}{cnt['0RATED']}{X} {P}Bug:{NB}{cnt['BUG/CDN']}{X} "
                            f"{O}SNI:{NB}{cnt['SNI']}{X} {R}Blk:{NB}{cnt['BLK']}{X}"
                        )
                        sys.stdout.flush()
        except KeyboardInterrupt:
            print(f"\n\n {O}[PAUSED {NB}{scanned}/{total}{O}] {G}[R]{X} Resume  {P}[M]{X} Save & Menu")
            if input(f" {O}-> [R/M]: {X}").strip().lower() == "m":
                done_flag = True

    print("\n"); dots()
    saved = save_log(carrier, mode, hits)
    print(f" {G}\033[1mCOMPLETE\033[0m | Saved: {NB}{saved}{X}")
    print(f" {G}0R:{NB}{cnt['0RATED']}{X} | {P}Bug:{NB}{cnt['BUG/CDN']}{X} | {B}SNI:{NB}{cnt['SNI']}{X} | {R}Blk:{NB}{cnt['BLK']}{X}")
    dots()
    return input(f"\n {O}-> {NB}[N]{G} Again  {NB}[M/E]{R} Menu{X}: ").strip().lower() == "n"

def main():
    while True:
        det, slots = detect_sims()
        d_idx = str(slots.index(det) + 1) if det in slots else "1"
        banner(det, "CONFIG")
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

        mode = "ONLINE PRECISION" if net_online() else "0MB OFFLINE PROBE"
        if not execute_scan(carrier, mode, gather_hosts(), threads):
            return

if __name__ == "__main__":
    main()
