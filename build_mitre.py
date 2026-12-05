import json, re, sys, urllib.request

URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
OUT = "mitre_techniques.json"

def clean(text, limit=450):
    text = re.sub(r"\(Citation: [^)]*\)", "", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"</?code>", "", text)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) <= limit:
        return text
    cut = text[:limit]
    end = cut.rfind(". ")
    return cut[: end + 1] if end > 150 else cut.rstrip() + "..."

def main():
    if len(sys.argv) > 1:
        print("reading local file", sys.argv[1])
        data = json.load(open(sys.argv[1]))
    else:
        print("downloading ATT&CK data (about 55 MB), please wait...")
        with urllib.request.urlopen(URL, timeout=120) as r:
            data = json.load(r)
    db = {}
    for o in data.get("objects", []):
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        tid = next((r["external_id"] for r in o.get("external_references", [])
                    if r.get("source_name") == "mitre-attack" and r.get("external_id")), None)
        if not tid:
            continue
        db[tid] = {
            "n": o.get("name", ""),
            "t": [p["phase_name"] for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"],
            "d": clean(o.get("description", "")),
            "s": [],
        }
    for tid in sorted(db):
        if "." in tid:
            parent = tid.split(".")[0]
            if parent in db:
                db[parent]["s"].append(tid)
    json.dump(db, open(OUT, "w"), separators=(",", ":"))
    print(f"saved {len(db)} techniques/sub-techniques to {OUT}")

main()
