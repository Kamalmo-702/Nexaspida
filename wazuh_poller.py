"""Pull new Wazuh alerts from the Wazuh Indexer and write them in the agent's format.

Alerts are stored in the Wazuh Indexer (OpenSearch, default port 9200), index
pattern wazuh-alerts-*, NOT in the manager API on port 55000.

Usage (live):
    export WAZUH_INDEXER_URL=https://<manager-ip>:9200
    export WAZUH_USER=<user>
    export WAZUH_PASS=<password>
    export WAZUH_INSECURE=1          # lab only: self-signed certificate
    python wazuh_poller.py                 # one poll, writes alerts_live.json
    python wazuh_poller.py --loop 30       # poll every 30 seconds

Usage (offline test, no network):
    python wazuh_poller.py --from-file hits.json

Options:
    --min-level N   only alerts with rule.level >= N (default 5)
    --out FILE      output file (default alerts_live.json)
    --size N        max alerts per poll (default 100)
    --reset         forget the saved position and start from now

Evidence counter: for authentication-failure alerts that carry a source IP, the
poller counts the failed-login alerts from the same IP and agent in the previous
COUNT_WINDOW_MIN minutes (env, default 10) and sets failed_logins to that count
(never lower than what the adapter already found). Each failed login produces
one alert (rule 5710 etc.) and the 8th produces the composite rule 5712, so the
count of alerts equals the number of failed events. It is still a floor: Wazuh
can suppress alerts, but it is far closer to the truth than the frequency value.

State is kept in poller_state.json (timestamp of the last alert seen), so each
alert is fetched once. First run starts from "now", not from old history.
Credentials come only from environment variables, never from the command line.
"""
import argparse, base64, datetime, json, os, ssl, sys, time
import urllib.request

AUTH_GROUPS = ["authentication_failed", "authentication_failures"]
# patch17: extra rule.groups names whose alerts also get a failed_logins-style
# count (e.g. recon, ids, web, attack). Empty by default: no behavior change
# unless set. Verify the exact group names your own alerts carry before setting.
EVIDENCE_GROUPS = set(AUTH_GROUPS) | set(
    x.strip() for x in os.environ.get("EVIDENCE_GROUPS", "").split(",") if x.strip())
WINDOW_MIN = int(os.environ.get("COUNT_WINDOW_MIN", "10"))
TS_FMT = "%Y-%m-%dT%H:%M:%S.%f%z"

from wazuh_adapter import convert

STATE = "poller_state.json"


def load_state():
    try:
        return json.load(open(STATE))
    except (OSError, ValueError):
        return {}


def save_state(st):
    json.dump(st, open(STATE, "w"))


def build_query(since, min_level, size):
    return {
        "size": size,
        "sort": [{"timestamp": {"order": "asc"}}],
        "query": {"bool": {"filter": [
            {"range": {"timestamp": {"gt": since}}},
            {"range": {"rule.level": {"gte": min_level}}},
        ]}},
    }


def fetch_live(since, min_level, size):
    base = os.environ.get("WAZUH_INDEXER_URL")
    user, pw = os.environ.get("WAZUH_USER"), os.environ.get("WAZUH_PASS")
    if not (base and user and pw):
        sys.exit("Set WAZUH_INDEXER_URL, WAZUH_USER and WAZUH_PASS first.")
    ctx = ssl.create_default_context()
    if os.environ.get("WAZUH_INSECURE") == "1":      # lab only
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(
        base.rstrip("/") + "/wazuh-alerts-*/_search",
        data=json.dumps(build_query(since, min_level, size)).encode(),
        headers={
            "Content-Type": "application/json",
            "Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode(),
        },
        method="POST",
    )
    with urllib.request.urlopen(req, context=ctx, timeout=20) as r:
        return json.load(r)["hits"]["hits"]


def fetch_file(path, since, min_level):
    obj = json.load(open(path))
    hits = obj["hits"]["hits"] if isinstance(obj, dict) and "hits" in obj else (
        obj if isinstance(obj, list) else [obj])
    out = []
    for h in hits:
        s = h.get("_source", h)
        lvl = (s.get("rule") or {}).get("level") or 0
        if s.get("timestamp", "") > since and int(lvl) >= min_level:
            out.append(h)
    return sorted(out, key=lambda h: h.get("_source", h).get("timestamp", ""))


def _ssl_ctx():
    ctx = ssl.create_default_context()
    if os.environ.get("WAZUH_INSECURE") == "1":      # lab only
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _auth_header():
    user, pw = os.environ.get("WAZUH_USER"), os.environ.get("WAZUH_PASS")
    return "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()


def _window(ts):
    end = datetime.datetime.strptime(ts, TS_FMT).astimezone(datetime.timezone.utc)
    start = end - datetime.timedelta(minutes=WINDOW_MIN)
    f = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S.") + f"{d.microsecond // 1000:03d}+0000"
    return f(start), f(end)


def count_live(ip, agent, ts):
    start, end = _window(ts)
    flt = [{"term": {"data.srcip": ip}},
           {"terms": {"rule.groups": list(EVIDENCE_GROUPS)}},
           {"range": {"timestamp": {"gte": start, "lte": end}}}]
    if agent:
        flt.append({"term": {"agent.name": agent}})
    req = urllib.request.Request(
        os.environ["WAZUH_INDEXER_URL"].rstrip("/") + "/wazuh-alerts-*/_count",
        data=json.dumps({"query": {"bool": {"filter": flt}}}).encode(),
        headers={"Content-Type": "application/json", "Authorization": _auth_header()},
        method="POST")
    with urllib.request.urlopen(req, context=_ssl_ctx(), timeout=20) as r:
        return int(json.load(r)["count"])


def count_file(ip, agent, ts, all_hits):
    start, end = _window(ts)
    n = 0
    for h in all_hits:
        s = h.get("_source", h)
        d, r = s.get("data") or {}, s.get("rule") or {}
        if (d.get("srcip") == ip and set(r.get("groups") or []) & EVIDENCE_GROUPS
                and (not agent or (s.get("agent") or {}).get("name") == agent)
                and start <= s.get("timestamp", "")[:23] + "+0000" <= end):
            n += 1
    return n


def add_counts(alerts, hits, all_hits=None):
    for a, h in zip(alerts, hits):
        s = h.get("_source", h)
        groups = set((s.get("rule") or {}).get("groups") or [])
        ip = a.get("srcip")
        if not ip or not (groups & EVIDENCE_GROUPS):
            continue
        try:
            n = (count_file(ip, a.get("agent"), s["timestamp"], all_hits) if all_hits is not None
                 else count_live(ip, a.get("agent"), s["timestamp"]))
        except Exception as e:           # never break polling over the counter
            print("count failed:", e)
            continue
        a["failed_logins"] = max(int(a.get("failed_logins") or 0), n)


def poll_once(args):
    st = load_state()
    if args.reset or "last_ts" not in st:
        st["last_ts"] = (datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+0000")
                         if not args.from_file else "")
    hits = (fetch_file(args.from_file, st["last_ts"], args.min_level) if args.from_file
            else fetch_live(st["last_ts"], args.min_level, args.size))
    if not hits:
        print("no new alerts")
        save_state(st)
        return 0
    alerts = [convert(h) for h in hits]
    all_hits = None
    if args.from_file:
        o = json.load(open(args.from_file))
        all_hits = o["hits"]["hits"] if isinstance(o, dict) and "hits" in o else (o if isinstance(o, list) else [o])
    add_counts(alerts, hits, all_hits)
    # keep the Wazuh index id so every decision can be traced back to the alert
    for a, h in zip(alerts, hits):
        a["id"] = a.get("id") or h.get("_id")
    json.dump(alerts, open(args.out, "w"), indent=2, ensure_ascii=False)
    st["last_ts"] = max(h.get("_source", h).get("timestamp", "") for h in hits)
    save_state(st)
    print(f"wrote {len(alerts)} alert(s) to {args.out}")
    return len(alerts)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--from-file")
    ap.add_argument("--loop", type=int, default=0)
    ap.add_argument("--min-level", type=int, default=5)
    ap.add_argument("--out", default="alerts_live.json")
    ap.add_argument("--size", type=int, default=100)
    ap.add_argument("--reset", action="store_true")
    a = ap.parse_args()
    if a.loop:
        while True:
            try:
                poll_once(a)
            except Exception as e:        # keep polling through network drops
                print("poll failed:", e)
            a.reset = False
            time.sleep(a.loop)
    else:
        poll_once(a)
