#!/usr/bin/env python3
import base64, hashlib, hmac, json, os, platform, shutil, sys, time, uuid, urllib.request

SECRET = b"senzobest"
ONLINE_CHECK_URL = ""

HOME = os.path.expanduser("~")
VAULT = os.path.join(HOME, ".tf_vault")
LIC_PATH = os.path.join(VAULT, "license_state.json")

R, B, NB, G, P, O, W, X = "\033[91m","\033[96m","\033[38;5;195m","\033[92m","\033[95m","\033[38;5;208m","\033[97m","\033[0m"

def dots():
    print(f" {R}·{O}·{P}·{G}·{B}·{NB}·{W}·{NB}·{B}·{G}·{P}·{O}·{R}·{X}")

def animate_processing():
    steps = [
        "Initializing MK ZEE security engine",
        "Binding hardware & Termux fingerprint",
        "Verifying offline/online readiness",
        "Generating unique Device ID",
    ]
    for msg in steps:
        for frame in ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴"):
            sys.stdout.write(f"\r\033[K {B}{frame}{X} {O}{msg}{X} {NB}·░▒▓{X}")
            sys.stdout.flush()
            time.sleep(0.11)
        sys.stdout.write(f"\r\033[K {G}[✓]{X} {W}{msg}{X}\n")
        sys.stdout.flush()

def get_device_id():
    raw = f"{platform.node()}|{os.environ.get('PREFIX','')}|{uuid.getnode()}|{os.environ.get('USER','')}"
    return "MKZEE-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12].upper()

def load_state():
    os.makedirs(VAULT, exist_ok=True)
    if os.path.isfile(LIC_PATH):
        try:
            with open(LIC_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {"used_nonces": [], "exp": 0, "device_id": ""}

def save_state(st):
    os.makedirs(VAULT, exist_ok=True)
    with open(LIC_PATH, "w", encoding="utf-8") as f:
        json.dump(st, f)

def online_check(did, nonce):
    if not ONLINE_CHECK_URL:
        return True
    try:
        sep = "&" if "?" in ONLINE_CHECK_URL else "?"
        with urllib.request.urlopen(f"{ONLINE_CHECK_URL}{sep}id={did}&nonce={nonce}", timeout=2.5) as r:
            d = json.loads(r.read().decode("utf-8", errors="ignore"))
            if d.get("used") is True or d.get("revoked") is True:
                return False
    except Exception:
        return True
    return True

def install_suite():
    os.makedirs(VAULT, exist_ok=True)
    share_dir = os.path.expanduser("~/storage/downloads/TECH_FINDER_Share")
    for fn in ("sim_helper.py", "techfinder.py", "tech.py", "zerofinder.py"):
        for cand in (os.path.join(HOME, fn), os.path.join(share_dir, fn)):
            if os.path.isfile(cand):
                shutil.copy2(cand, os.path.join(VAULT, fn))
                break

def format_remaining(exp):
    rem = max(0, int(exp) - int(time.time()))
    days = rem // 86400
    hrs = (rem % 86400) // 3600
    mins = (rem % 3600) // 60
    if days > 0:
        return f"{days}d {hrs}h {mins}m"
    return f"{hrs}h {mins}m"

def redeem_key(did, key_str):
    try:
        pad = "=" * (-len(key_str) % 4)
        outer = json.loads(base64.urlsafe_b64decode(key_str + pad).decode("utf-8"))
        p_b64, sig = outer["p"], outer["s"]
        raw = base64.urlsafe_b64decode(p_b64 + "=" * (-len(p_b64) % 4))
        expected = hmac.new(SECRET, raw, hashlib.sha256).hexdigest()[:20]
        if not hmac.compare_digest(sig, expected):
            return False, "Invalid key signature."
        payload = json.loads(raw.decode("utf-8"))
    except Exception:
        return False, "Invalid key format."

    if payload.get("id") != did:
        return False, "This key was not issued for your Device ID."
    exp = int(payload.get("exp", 0))
    now = int(time.time())
    if now >= exp:
        return False, "This key has expired."

    nonce = payload.get("n", "")
    st = load_state()
    if nonce in st.get("used_nonces", []):
        return False, "Key already used once (one-time key only)."
    if not online_check(did, nonce):
        return False, "Key already claimed."

    st["used_nonces"].append(nonce)
    st["exp"] = exp
    st["device_id"] = did
    save_state(st)
    install_suite()
    return True, exp

def show_launch_guide(exp):
    dots()
    print(f" {G}\033[1mINSTALLATION COMPLETE • ACCESS ACTIVE\033[0m")
    print(f" {O}Available For : {NB}\033[1m{format_remaining(exp)}\033[0m {W}(until {time.ctime(exp)}){X}")
    print(f" {B}How To Launch : {G}\033[1mtf\033[0m {W}or {G}\033[1mpython ~/.tf_vault/techfinder.py\033[0m")
    print(f" {B}How To Use    : {W}Pick [1] TECH or [2] ZERO-FINDER, choose SIM & threads (up to 5000), press Ctrl+C to pause/resume or [M] for menu.{X}")
    dots()
    input(f"\n {P}-> Press Enter to open TECH FINDER HUB...{X}")

def main():
    os.system("clear")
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
    animate_processing()
    did = get_device_id()
    st = load_state()

    if int(time.time()) < int(st.get("exp", 0)) and os.path.isfile(os.path.join(VAULT, "techfinder.py")):
        show_launch_guide(int(st["exp"]))
        os.system(f"python3 {os.path.join(VAULT, 'techfinder.py')}")
        return

    print()
    dots()
    print(f" {B}YOUR DEVICE ID : {G}\033[1m{did}{X}")
    dots()
    print(f" {R}\033[1m[IMPORTANT]\033[0m {W}Thanks for Trusting MK ZEE with his tools. Copy the id highlighted in green to Senzo Zwane on WHATSAPP: {G}\033[1m0763257032\033[0m {W}so you can get you keys🗝️...{X}")
    dots()
    print(f"\n {P}\033[1m>>> ENTER GIVEN KEY OPTION <<<{X}")
    key = input(f" {O}\033[1mPaste Your One-Time Key: {G}\033[1m").strip()
    print(X, end="")

    if not key:
        print(f" {R}[!] No key entered. Run again once you have your key.{X}")
        return

    ok, info = redeem_key(did, key)
    if not ok:
        print(f" {R}\033[1m[✖] Activation Failed: {info}{X}")
        return

    show_launch_guide(info)
    os.system(f"python3 {os.path.join(VAULT, 'techfinder.py')}")

if __name__ == "__main__":
    main()
