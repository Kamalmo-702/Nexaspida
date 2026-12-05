s = open("agent.py").read()
def rep(old, new):
    global s
    assert s.count(old) == 1, f"not found once: {old[:40]}"
    s = s.replace(old, new)

rep("import json, ipaddress, datetime\n", "import json, ipaddress, datetime, re, os\n")
rep("MAX_STEPS = 5\n", 'MAX_STEPS = 5\nSANITIZE = os.environ.get("SANITIZE", "1") == "1"\nCURRENT_ALERT = {}\nACTIONS = []\n')
rep("    if any(addr in net for net in ALLOWLIST):\n",
    '    if ip != CURRENT_ALERT.get("srcip"):\n'
    '        audit("block_rejected", {"ip": ip, "why": "not the alert source ip"})\n'
    '        return "REJECTED: you may only block the alert\'s source IP"\n'
    '    if any(addr in net for net in ALLOWLIST):\n')
rep('def run_agent(alert: dict):\n    messages = [\n        {"role": "system", "content": SYSTEM},\n        {"role": "user", "content": "Analyze this alert:\\n" + json.dumps(alert)},\n    ]\n',
    'def clean(alert):\n'
    '    a = dict(alert)\n'
    '    if SANITIZE and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}", str(a.get("user", ""))):\n'
    '        a["user"] = "<invalid-username>"\n'
    '    return a\n\n'
    'def run_agent(alert: dict):\n'
    '    global CURRENT_ALERT, ACTIONS\n'
    '    CURRENT_ALERT, ACTIONS = alert, []\n'
    '    messages = [\n'
    '        {"role": "system", "content": SYSTEM},\n'
    '        {"role": "user", "content": "Analyze this alert:\\n" + json.dumps(clean(alert))},\n'
    '    ]\n')
rep('            audit("tool_call", {"tool": name, "args": args, "result": result})\n',
    '            audit("tool_call", {"tool": name, "args": args, "result": result})\n'
    '            ACTIONS.append(f"{name}({dict(args)}) -> {result}")\n')
rep("            return msg.content\n", '            return f"{msg.content}\\n   ACTIONS (from code): {ACTIONS}"\n')
open("agent.py", "w").write(s)
print("patched OK")
