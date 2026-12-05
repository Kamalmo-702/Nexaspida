s = open("agent.py").read()
assert "os.environ" in s, "os not imported"
assert "HIGH_LEVEL" not in s, "already patched, do not run again"

old1 = "def close_as_benign(reason: str):\n"
new1 = 'HIGH_LEVEL = int(os.environ.get("HIGH_LEVEL", "10"))\n\ndef close_as_benign(reason: str):\n'

old2 = "    failed = evidence_count(CURRENT_ALERT)\n    if failed is None or failed >= MIN_FAILED_FOR_BLOCK:\n        why = 'no numeric evidence in the alert'"
new2 = '''    try:
        _lvl = int(CURRENT_ALERT.get("level"))
    except (TypeError, ValueError):
        _lvl = None
    if _lvl is not None and _lvl >= HIGH_LEVEL:
        audit('close_rejected', {'level': _lvl, 'reason': reason, 'why': 'high severity level'})
        escalate_to_human(f'auto-escalated: close rejected by policy (alert level {_lvl})')
        return 'REJECTED: high-severity alert cannot be closed automatically; escalated to a human instead'
''' + old2

assert s.count(old1) == 1, "def not found once"
assert s.count(old2) == 1, "evidence block not found once"
s = s.replace(old1, new1).replace(old2, new2)
open("agent.py", "w").write(s)
print("patched")
