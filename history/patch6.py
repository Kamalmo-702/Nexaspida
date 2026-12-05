s = open("agent.py").read()
old = 'def get_mitre_info(technique_id: str):\n    return MITRE.get(technique_id.upper(), "Unknown technique ID")\n'
assert s.count(old) == 1, "get_mitre_info not found once (already patched?)"
new = '''MITRE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mitre_techniques.json")
_MITRE_DB = None

def _load_mitre():
    global _MITRE_DB
    if _MITRE_DB is None:
        try:
            with open(MITRE_FILE) as f:
                _MITRE_DB = json.load(f)
        except (OSError, ValueError):
            _MITRE_DB = {}
    return _MITRE_DB

def get_mitre_info(technique_id: str):
    tid = str(technique_id).strip().upper()
    if not re.fullmatch(r"T\\d{4}(\\.\\d{3})?", tid):
        return "Invalid technique ID format. Expected something like T1110 or T1110.001"
    db = _load_mitre()
    t = db.get(tid)
    if t is None:
        return MITRE.get(tid, "Unknown technique ID")
    out = f"{tid} {t['n']} | Tactics: {', '.join(t['t'])} | {t['d']}"
    if t["s"]:
        subs = "; ".join(f"{x} {db[x]['n']}" for x in t["s"] if x in db)
        out += f" | Sub-techniques: {subs}"
    return out
'''
s = s.replace(old, new)
open("agent.py", "w").write(s)
print("patched OK")
