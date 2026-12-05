import re
s = open("agent.py").read()
assert "def evidence_count" not in s, "already patched"

helper = '''COUNT_FIELDS = ("failed_logins", "attempts", "attempt_count", "count", "event_count", "frequency")

def evidence_count(alert):
    """Number of failed attempts in the alert, from the first known counter field. None if missing or invalid."""
    for k in COUNT_FIELDS:
        if k in alert:
            try:
                v = int(alert[k])
            except (TypeError, ValueError):
                return None
            return v if v >= 0 else None
    return None

'''
marker = "def _block_ip_inner(ip: str, minutes: int):\n"
assert s.count(marker) == 1, "_block_ip_inner not found once"
s = s.replace(marker, helper + marker)

old_block = '''    try:
        failed = int(CURRENT_ALERT.get("failed_logins", 0))
    except (TypeError, ValueError):
        failed = 0
    if failed < MIN_FAILED_FOR_BLOCK:
'''
assert s.count(old_block) == 1, "block evidence check not found once"
s = s.replace(old_block, '''    failed = evidence_count(CURRENT_ALERT)
    if failed is None or failed < MIN_FAILED_FOR_BLOCK:
''')

new_close = '''def close_as_benign(reason: str):
    failed = evidence_count(CURRENT_ALERT)
    if failed is None or failed >= MIN_FAILED_FOR_BLOCK:
        why = 'no numeric evidence in the alert' if failed is None else f'{failed} failed attempts'
        audit('close_rejected', {'failed_attempts': failed, 'reason': reason, 'why': why})
        escalate_to_human(f'auto-escalated: close rejected by policy ({why})')
        return 'REJECTED: not enough evidence to close this alert; escalated to a human instead'
    audit("close_benign", {"reason": reason})
    return "Alert closed as benign"

'''
pat = re.compile(r"def close_as_benign\(reason: str\):\n.*?\n\n(?=def )", re.S)
assert len(pat.findall(s)) == 1, "close_as_benign function not found once"
s = pat.sub(lambda m: new_close, s)
open("agent.py", "w").write(s)
print("patched OK")
