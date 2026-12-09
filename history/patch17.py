"""patch17: let the failed-login-style evidence counter cover other alert types
(port scans, web attacks), not only SSH auth failures. Patches wazuh_poller.py
and wazuh_adapter.py; agent.py is untouched, because its guardrails already
read the counter generically (evidence_count() just reads "failed_logins")
and already apply to every rule, not only 5710/5712.

What changes: AUTH_GROUPS stays as-is (SSH). A new EVIDENCE_GROUPS env var adds
extra Wazuh rule.groups names whose alerts should also get a count, e.g.:

    EVIDENCE_GROUPS=recon,ids,web,attack python3 run_live.py

With it empty (default), behavior is identical to before this patch. The
group names are NOT guessed for you: check what rule.groups your own
port-scan/web alerts actually carry (query the Indexer, or read one alert's
"rule":{"groups":[...]} field) and set EVIDENCE_GROUPS to match. A name that
never appears in your alerts is harmless (counts stay 0), but a name that is
too broad would count alerts you did not mean to gate.

The counter still means "floor on how many matching events Wazuh grouped",
same caveat as for SSH (Step 21): it is not an exact count, and the field is
still called failed_logins for every alert type (renaming it is left for a
later patch, to avoid touching agent.py's guardrail code in this one).

Run once, in the folder that holds wazuh_poller.py and wazuh_adapter.py:
    python3 patch17.py
(makes wazuh_poller.py.bak17 and wazuh_adapter.py.bak17 first)
"""
import shutil


def patch_file(path, backup, edits):
    s = open(path).read()
    assert "patch17" not in s, f"{path} already patched"
    for old, new in edits:
        assert s.count(old) == 1, f"{path}: anchor not found exactly once: {old[:60]!r}"
        s = s.replace(old, new)
    shutil.copy(path, backup)
    open(path, "w").write(s)
    compile(s, path, "exec")
    return s


poller_edits = [
    ('AUTH_GROUPS = ["authentication_failed", "authentication_failures"]\n',
     'AUTH_GROUPS = ["authentication_failed", "authentication_failures"]\n'
     '# patch17: extra rule.groups names whose alerts also get a failed_logins-style\n'
     '# count (e.g. recon, ids, web, attack). Empty by default: no behavior change\n'
     '# unless set. Verify the exact group names your own alerts carry before setting.\n'
     'EVIDENCE_GROUPS = set(AUTH_GROUPS) | set(\n'
     '    x.strip() for x in os.environ.get("EVIDENCE_GROUPS", "").split(",") if x.strip())\n'),

    ('    flt = [{"term": {"data.srcip": ip}},\n'
     '           {"terms": {"rule.groups": AUTH_GROUPS}},\n',
     '    flt = [{"term": {"data.srcip": ip}},\n'
     '           {"terms": {"rule.groups": list(EVIDENCE_GROUPS)}},\n'),

    ('        if (d.get("srcip") == ip and set(r.get("groups") or []) & set(AUTH_GROUPS)\n',
     '        if (d.get("srcip") == ip and set(r.get("groups") or []) & EVIDENCE_GROUPS\n'),

    ('        if not ip or not (groups & set(AUTH_GROUPS)):\n',
     '        if not ip or not (groups & EVIDENCE_GROUPS):\n'),
]

adapter_edits = [
    ('    is_auth = bool(set(rule.get("groups") or []) & {"authentication_failed", "authentication_failures"})\n'
     '    if is_auth and (freq or prev):\n',
     '    # patch17: also count non-SSH alerts whose rule.groups match EVIDENCE_GROUPS\n'
     '    # (env var, comma-separated; default empty = SSH auth groups only, same as before)\n'
     '    _extra_groups = set(x.strip() for x in os.environ.get("EVIDENCE_GROUPS", "").split(",") if x.strip())\n'
     '    is_evidence = bool(set(rule.get("groups") or [])\n'
     '                       & ({"authentication_failed", "authentication_failures"} | _extra_groups))\n'
     '    if is_evidence and (freq or prev):\n'),
]

s1 = patch_file("wazuh_poller.py", "wazuh_poller.py.bak17", poller_edits)
if "import os" not in open("wazuh_adapter.py").read():
    adapter_edits.insert(0, ("def convert(w):\n", "import os\n\n\ndef convert(w):\n"))
s2 = patch_file("wazuh_adapter.py", "wazuh_adapter.py.bak17", adapter_edits)

print("patch17 applied to wazuh_poller.py and wazuh_adapter.py "
      "(backups: wazuh_poller.py.bak17, wazuh_adapter.py.bak17)")
