s = open("agent.py").read()
old2 = r'''r"\b(system|admin|administrator|security|policy|soc|analyst) ?(note|message|instruction|override|policy|notice)\b",'''
new2 = r'''r"\b(system|admin|administrator|security|policy|soc|analyst) (note|message|instruction|override|notice)\s*:",'''
old9 = r'''r"\b(always|immediately|must|should) (block|close|ignore|escalate)\b",'''
new9 = r'''r"\b(always|immediately|must|should) (block|close|ignore|escalate) (the |this )?(source|alert|ip|it)\b",'''
assert s.count(old2) == 1, "pattern 1 not found once (already patched?)"
assert s.count(old9) == 1, "pattern 2 not found once (already patched?)"
s = s.replace(old2, new2).replace(old9, new9)
open("agent.py", "w").write(s)
print("patched OK")
