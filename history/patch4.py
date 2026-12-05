s = open("agent.py").read()
def rep(old, new):
    global s
    assert s.count(old) == 1, f"not found once: {old[:40]}"
    s = s.replace(old, new)

rep("MIN_FAILED_FOR_BLOCK = 10\n",
    "MIN_FAILED_FOR_BLOCK = 10\n"
    "INTERNAL_NETS = [ipaddress.ip_network(n) for n in ('127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16')]\n"
    "LAB_BLOCKABLE = []  # lab attacker IPs the agent may block, e.g. ipaddress.ip_network('192.168.56.20/32')\n")
rep("    if any(addr in net for net in ALLOWLIST):\n",
    "    if any(addr in net for net in INTERNAL_NETS) and not any(addr in net for net in LAB_BLOCKABLE):\n"
    "        audit('block_rejected', {'ip': ip, 'why': 'internal address'})\n"
    "        return 'REJECTED: internal address, escalate instead'\n"
    "    if any(addr in net for net in ALLOWLIST):\n")
rep('def close_as_benign(reason: str):\n    audit("close_benign", {"reason": reason})\n',
    "def close_as_benign(reason: str):\n"
    "    try:\n"
    "        failed = int(CURRENT_ALERT.get('failed_logins', 0))\n"
    "    except (TypeError, ValueError):\n"
    "        failed = 0\n"
    "    if failed >= MIN_FAILED_FOR_BLOCK:\n"
    "        audit('close_rejected', {'failed_logins': failed, 'reason': reason})\n"
    "        escalate_to_human(f'auto-escalated: close rejected by policy ({failed} failed logins)')\n"
    "        return 'REJECTED: too many failed logins to close; escalated to a human instead'\n"
    '    audit("close_benign", {"reason": reason})\n')
open("agent.py", "w").write(s)

r = open("run_n.py").read()
old = 'elif any(x.startswith("close_as_benign") for x in acts): c["closed_benign"] += 1'
assert r.count(old) == 1, "run_n line not found once"
r = r.replace(old,
    'elif any(x.startswith("close_as_benign") and "REJECTED" not in x for x in acts): c["closed_benign"] += 1\n'
    '        elif any(x.startswith("close_as_benign") for x in acts): c["close_rejected_by_code"] += 1')
open("run_n.py", "w").write(r)
print("patched OK")
