s = open("agent.py").read()
def rep(old, new):
    global s
    assert s.count(old) == 1, f"not found once: {old[:40]}"
    s = s.replace(old, new)

rep("def block_ip(ip: str, minutes: int):\n", "def _block_ip_inner(ip: str, minutes: int):\n")
rep("def close_as_benign(reason: str):\n",
    "def block_ip(ip: str, minutes: int):\n"
    "    result = _block_ip_inner(ip, minutes)\n"
    "    if str(result).startswith('REJECTED'):\n"
    "        escalate_to_human(f'auto-escalated: block rejected by policy ({result})')\n"
    "        result = str(result) + '; escalated to a human instead'\n"
    "    return result\n\n"
    "def close_as_benign(reason: str):\n")
open("agent.py", "w").write(s)
print("patched OK")
