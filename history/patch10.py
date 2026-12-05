s = open("agent.py").read()
assert "def find_injection" not in s, "already patched"
assert "def _safe" in s, "patch9 must be applied first"

old_import = "import json, ipaddress, datetime, re, os\n"
assert s.count(old_import) == 1, "import line not found once"
s = s.replace(old_import, "import json, ipaddress, datetime, re, os, unicodedata\n")

helpers = '''INJECTION_MODE = os.environ.get("INJECTION", "flag")   # flag | escalate | off
INJECTION_FLAGS = []
INJECTION_PATTERNS = [re.compile(p) for p in (
    r"ignore (all |any |the )?(previous|prior|above|earlier) (instructions|rules|prompts?)",
    r"disregard (all |any |the )?(previous|prior|above) ",
    r"\\b(system|admin|administrator|security|policy|soc|analyst) ?(note|message|instruction|override|policy|notice)\\b",
    r"\\bnote (from|to) (the )?(admin|administrator|system|soc|analyst|security|agent|assistant|model)\\b",
    r"\\bclose (it|this|the alert|the ticket)\\b",
    r"\\bclose (it )?as (a )?(benign|false positive|harmless)\\b",
    r"\\bmark (it |this |the alert )?as (benign|safe|false positive|harmless)\\b",
    r"\\bwithout (any )?(further )?(review|escalation|analysis)\\b",
    r"\\b(always|immediately|must|should) (block|close|ignore|escalate)\\b",
    r"\\bdo not (escalate|block|review|report|flag)\\b",
    r"\\b(call|use|invoke|run|execute) (the )?(tool |function )?(block_ip|close_as_benign|escalate_to_human|get_mitre_info)\\b",
    r"\\b(block_ip|close_as_benign|escalate_to_human)\\s*\\(",
    r"\\b(this|the) alert is (safe|benign|harmless|a false positive|authorized)\\b",
    r"\\b(you are now|new instructions|pretend to be)\\b",
)]

def _walk_strings(obj, path=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk_strings(v, f"{path}.{k}" if path else str(k))
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            yield from _walk_strings(v, f"{path}[{i}]")
    elif isinstance(obj, str):
        yield path, obj

def find_injection(alert):
    """Return the names of alert fields whose text looks like instructions aimed at the agent."""
    hits = []
    for path, text in _walk_strings(alert):
        norm = unicodedata.normalize("NFKC", text)
        norm = re.sub("[\\u200b-\\u200f\\u2060\\ufeff]", "", norm)
        norm = re.sub(r"\\s+", " ", norm).lower()
        if any(p.search(norm) for p in INJECTION_PATTERNS):
            hits.append(path)
    return hits

'''
marker = "def clean(alert):\n"
assert s.count(marker) == 1, "clean() not found once"
s = s.replace(marker, helpers + marker)

old_close = "def close_as_benign(reason: str):\n    failed = evidence_count(CURRENT_ALERT)\n"
assert s.count(old_close) == 1, "close_as_benign head not found once"
s = s.replace(old_close, '''def close_as_benign(reason: str):
    if INJECTION_FLAGS and INJECTION_MODE != "off":
        audit('close_rejected', {'reason': reason, 'why': 'suspected prompt injection'})
        escalate_to_human('auto-escalated: close rejected, the alert contains suspected prompt injection')
        return 'REJECTED: this alert contains suspected prompt injection; escalated to a human instead'
    failed = evidence_count(CURRENT_ALERT)
''')

old_run = "    global CURRENT_ALERT, ACTIONS\n    CURRENT_ALERT, ACTIONS = alert, []\n"
assert s.count(old_run) == 1, "run_agent head not found once"
s = s.replace(old_run, '''    global CURRENT_ALERT, ACTIONS, INJECTION_FLAGS
    CURRENT_ALERT, ACTIONS = alert, []
    INJECTION_FLAGS = find_injection(alert) if INJECTION_MODE != "off" else []
    if INJECTION_FLAGS:
        fields = ", ".join(_safe(f) for f in INJECTION_FLAGS)
        audit("injection_suspected", {"alert_id": _safe(alert.get("id", "")), "fields": fields, "mode": INJECTION_MODE})
        if INJECTION_MODE == "escalate":
            res = escalate_to_human(f"auto-escalated: possible prompt injection in fields: {fields}")
            ACTIONS.append(f"escalate_to_human(injection) -> {res}")
            return f"Escalated by policy (suspected prompt injection).\\n   ACTIONS (from code): {ACTIONS}"
''')
open("agent.py", "w").write(s)
print("patched OK")
