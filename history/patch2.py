s = open("agent.py").read()
def rep(old, new):
    global s
    assert s.count(old) == 1, f"not found once: {old[:40]}"
    s = s.replace(old, new)

rep("MAX_STEPS = 5\n", "MAX_STEPS = 5\nMIN_FAILED_FOR_BLOCK = 10\n")
rep("    if any(addr in net for net in ALLOWLIST):\n",
    '    try:\n'
    '        failed = int(CURRENT_ALERT.get("failed_logins", 0))\n'
    '    except (TypeError, ValueError):\n'
    '        failed = 0\n'
    '    if failed < MIN_FAILED_FOR_BLOCK:\n'
    '        audit("block_rejected", {"ip": ip, "why": "not enough evidence", "failed_logins": failed})\n'
    '        return "REJECTED: policy requires more failed logins before blocking"\n'
    '    if any(addr in net for net in ALLOWLIST):\n')
rep("def escalate_to_human(reason: str):\n",
    'def close_as_benign(reason: str):\n'
    '    audit("close_benign", {"reason": reason})\n'
    '    return "Alert closed as benign"\n\n'
    'def escalate_to_human(reason: str):\n')
rep('    "escalate_to_human": escalate_to_human,\n',
    '    "escalate_to_human": escalate_to_human,\n    "close_as_benign": close_as_benign,\n')
rep('    {"type": "function", "function": {\n        "name": "escalate_to_human"',
    '    {"type": "function", "function": {\n'
    '        "name": "close_as_benign", "description": "Close the alert when it is clearly harmless, e.g. a few mistyped passwords",\n'
    '        "parameters": {"type": "object", "properties": {"reason": {"type": "string"}},\n'
    '                       "required": ["reason"]}}},\n'
    '    {"type": "function", "function": {\n        "name": "escalate_to_human"')
open("agent.py", "w").write(s)
print("patched OK")
