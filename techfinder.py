#!/usr/bin/env python3
import os, sys, importlib.util
sys.path.insert(0, os.path.expanduser("~"))
from sim_helper import detect_sims

R, B, NB, G, P, O, W, X = "\033[91m","\033[96m","\033[38;5;195m","\033[92m","\033[95m","\033[38;5;208m","\033[97m","\033[0m"
H = os.path.expanduser("~")

def dots():
    print(f" {R}·{O}·{P}·{G}·{B}·{NB}·{W}·{NB}·{B}·{G}·{P}·{O}·{R}·{X}")

def launch(mod_name, fn):
    p = os.path.join(H, fn)
    if not os.path.isfile(p):
        return print(f"{R}[!] Missing {p}{X}")
    sp = importlib.util.spec_from_file_location(mod_name, p)
    m = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(m)
    try:
        if hasattr(m, "main"): m.main()
    except SystemExit: pass

def logs_view():
    os.system("clear"); dots()
    dl = os.path.expanduser("~/storage/downloads")
    dirs = [os.path.join(dl, d) for d in ("TECH_Results","ZeroFinder_Results","TECH_FINDER_Share")]
    files = [os.path.join(d, f) for d in dirs if os.path.isdir(d) for f in sorted(os.listdir(d), reverse=True) if os.path.isfile(os.path.join(d, f))]
    print(f" {O}\033[1mSAVED LOGS & SHARE BUNDLE{X}\n")
    for i, fp in enumerate(files[:25], 1):
        print(f"  {NB}\033[1m[{i}]\033[0m {G}{fp.replace(dl, '0/Download')}{X}")
    if not files: print(f" {R}[!] No saved files yet.{X}")
    input(f"\n {P}-> Enter or [M] Menu: {X}")

def main():
    while True:
        os.system("clear")
        _, slots = detect_sims()
        print(f"""{G}\033[1m
  ████████╗███████╗ ██████╗██╗  ██╗
  ╚══██╔══╝██╔════╝██╔════╝██║  ██║
     ██║   █████╗  ██║     ███████║
     ██║   ██╔══╝  ██║     ██╔══██║
     ██║   ███████╗╚██████╗██║  ██║
     ╚═╝   ╚══════╝ ╚═════╝╚═╝  ╚═╝{P}
  ███████╗██╗███╗   ██╗██████╗ ███████╗██████╗
  ██╔════╝██║████╗  ██║██╔══██╗██╔════╝██╔══██╗
  █████╗  ██║██╔██╗ ██║██║  ██║█████╗  ██████╔╝
  ██╔══╝  ██║██║╚██╗██║██║  ██║██╔══╝  ██╔══██╗
  ██║     ██║██║ ╚████║██████╔╝███████╗██║  ██║
  ╚═╝     ╚═╝╚═╝  ╚═══╝╚═════╝ ╚══════╝╚═╝  ╚═╝{X}""")
        dots()
        print(f"{B}┌──────────────────────────────────────────────┐{X}")
        print(f"{B}│{X} {P}\033[1mTECH FINDER HUB v3.0\033[0m {W}• {G}MK ZEE / Senzo{X}  {B}│{X}")
        print(f"{B}│{X} {O}SIMs:{X} {NB}\033[1m{', '.join(slots)[:39]:<39}\033[0m{B}│{X}")
        print(f"{B}├──────────────────────────────────────────────┤{X}")
        print(f"{B}│{X} {NB}\033[1m[1]\033[0m {G}\033[1mTECH SCANNER\033[0m    {B}-> Precision SNI/Bug/0R{X} {B}│{X}")
        print(f"{B}│{X}     {W}TLS 443 + HTTP/CDN check, up to 5000T.{X} {B}│{X}")
        print(f"{B}│{X} {NB}\033[1m[2]\033[0m {P}\033[1mZERO-FINDER\033[0m     {B}-> Zero-Rate & Apache{X} {B}│{X}")
        print(f"{B}│{X}     {W}0MB/online host & server discovery.   {X} {B}│{X}")
        print(f"{B}│{X} {NB}\033[1m[3]\033[0m {O}\033[1mSAVED LOGS\033[0m      {B}-> View Saved Reports{X} {B}│{X}")
        print(f"{B}│{X}     {W}Inspect scan logs in 0/Download.      {X} {B}│{X}")
        print(f"{B}│{X} {NB}\033[1m[E]\033[0m {R}\033[1mEXIT HUB\033[0m        {B}-> Return to Termux {X} {B}│{X}")
        print(f"{B}└──────────────────────────────────────────────┘{X}")
        dots()
        c = input(f" {O}-> Select {NB}\033[1m[1-3/E]\033[0m{O}: {X}").strip().lower()
        if c == "1": launch("tech_mod", "tech.py")
        elif c == "2": launch("zf_mod", "zerofinder.py")
        elif c == "3": logs_view()
        elif c in ("e", "m"): break

if __name__ == "__main__": main()
