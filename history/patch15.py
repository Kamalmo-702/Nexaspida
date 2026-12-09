"""patch15: never close some rules automatically (default: 5710, SSH login with a
non-existent user). Such alerts are escalated even when the failure count is low,
because a non-existent user is more suspicious than a typo and a single alert
may be the first of a burst.  Override with env NEVER_CLOSE_RULES=5710,5503 or
NEVER_CLOSE_RULES= (empty) to switch it off.
Run once:  python3 patch15.py   (makes agent.py.bak15 first)
"""
import shutil

p = "agent.py"
s = open(p).read()
assert "NEVER_CLOSE_RULES" not in s, "already patched"

a1 = 'HIGH_LEVEL = int(os.environ.get("HIGH_LEVEL", "10"))'
assert s.count(a1) == 1, "HIGH_LEVEL line not found exactly once"
s = s.replace(a1, a1 + '\nNEVER_CLOSE_RULES = set(x.strip() for x in os.environ.get("NEVER_CLOSE_RULES", "5710").split(",") if x.strip())')

a2 = '    try:\n        _lvl = int(CURRENT_ALERT.get("level"))'
assert s.count(a2) == 1, "level check not found exactly once"
block = '''    if str(CURRENT_ALERT.get("rule_id")) in NEVER_CLOSE_RULES:
        audit('close_rejected', {'rule_id': str(CURRENT_ALERT.get("rule_id")), 'reason': reason, 'why': 'rule is never closed automatically'})
        escalate_to_human(f'auto-escalated: rule {CURRENT_ALERT.get("rule_id")} is never closed automatically')
        return 'REJECTED: this rule cannot be closed automatically; escalated to a human instead'
'''
s = s.replace(a2, block + a2)

shutil.copy(p, "agent.py.bak15")
open(p, "w").write(s)
compile(s, p, "exec")
print("patch15 applied")
