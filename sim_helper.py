import subprocess, urllib.request

ALIASES = {
    "vodacom": "VODACOM", "mtn": "MTN", "cell c": "CELL-C",
    "cellc": "CELL-C", "telkom": "TELKOM", "rain": "RAIN",
}

def clean_carrier(name):
    low = (name or "").strip().lower()
    for k, v in ALIASES.items():
        if k in low:
            return v
    toks = [p for p in "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in (name or "").strip().upper()).split("-") if p]
    return "-".join(toks) or "CARRIER"

def detect_sims():
    slots = []
    try:
        raw = subprocess.check_output(["getprop", "gsm.sim.operator.alpha"], timeout=1.5).decode("utf-8", errors="ignore").strip()
        for idx, part in enumerate(raw.split(","), start=1):
            val = part.strip()
            if val and val.lower() not in ("null", "none", "unknown", "no sim", "absent"):
                slots.append(f"{clean_carrier(val)}-SIM{idx}")
    except Exception:
        pass

    isp = None
    try:
        with urllib.request.urlopen("https://ipinfo.io/org", timeout=1.8) as r:
            txt = r.read(80).decode("utf-8", errors="ignore").strip()
            if txt:
                isp = clean_carrier(txt[:24])
    except Exception:
        pass

    if not slots:
        fb = f"{isp or 'OFFLINE-0MB'}-SIM1"
        return fb, [fb]

    active = next((s for s in slots if isp and s.startswith(isp + "-")), slots[0])
    return active, slots
