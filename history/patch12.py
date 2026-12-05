s = open("agent.py").read()
old = '''        if not msg.tool_calls:
            return f"{msg.content}\\n   ACTIONS (from code): {ACTIONS}"'''
new = '''        if not msg.tool_calls:
            if not any(a.startswith(("block_ip(", "escalate_to_human(", "close_as_benign(")) for a in ACTIONS):
                res = escalate_to_human("auto-escalated: model gave no decision")
                ACTIONS.append(f"escalate_to_human(no_decision) -> {res}")
            return f"{msg.content}\\n   ACTIONS (from code): {ACTIONS}"'''
assert s.count(old) == 1, "not found once"
open("agent.py", "w").write(s.replace(old, new))
print("patched")
