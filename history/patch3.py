s = open("agent.py").read()
old = "and external, otherwise escalate to a human. If unsure, escalate.\n"
assert s.count(old) == 1, "prompt line not found once"
new = ("and external, otherwise escalate to a human.\n"
       "Decision guide: 50 or more failed logins within a few minutes from an external IP is clearly "
       "a brute force attack, so block it. Fewer than 10 failed logins is usually a typing mistake, "
       "so close it as benign. Escalate only when the evidence is genuinely mixed or the source is internal.\n")
s = s.replace(old, new)
open("agent.py", "w").write(s)
print("patched OK")
