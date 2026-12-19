import sys, os, time, json, socket, struct, urllib.request
sys.path.insert(0, os.path.dirname(__file__))
from dnslib import udp_query

S, P = "127.0.0.1", 5353
passed = failed = 0

def querylog(qname):
    req = urllib.request.Request(
        "http://127.0.0.1:8080/api/querylog?limit=200",
        headers={"Authorization": "Bearer secret"})
    data = json.load(urllib.request.urlopen(req))
    evs = data if isinstance(data, list) else data.get("events", data.get("items", []))
    for e in evs:
        if e.get("qname", "").lower() == qname.lower():
            return e
    return None

def probe(qname, qtype=1):
    r, _ = udp_query(S, P, qname, qtype, timeout=3)
    time.sleep(0.05)
    e = querylog(qname)
    ips = [a[3] for a in r["answers"]]
    upstream = e.get("upstream") if e else "?"
    src = e.get("source") if e else "?"
    return {"rcode": r["rcode"], "ips": ips, "upstream": upstream, "source": src}

def chk(desc, got, want):
    global passed, failed
    ok = want(got)
    print("[%s] %-52s -> ips=%s upstream=%s src=%s rcode=%d"
          % ("PASS" if ok else "FAIL", desc, got["ips"], got["upstream"], got["source"], got["rcode"]))
    if ok: passed += 1
    else: failed += 1

print("=== Fixed-answer route.servers: mosdns/v2ray domain patterns ===")
chk("bare pinorder.test apex", probe("pinorder.test"), lambda g: "9.9.9.9" in g["ips"] and g["upstream"]=="pinned")
chk("bare pinorder.test subdomain", probe("sub.pinorder.test"), lambda g: g["upstream"]=="pinned")
chk("full:exact.test exact", probe("exact.test"), lambda g: "1.1.1.1" in g["ips"])
chk("full:exact.test NOT sub.exact.test", probe("sub.exact.test"), lambda g: "1.1.1.1" not in g["ips"])
chk("domain:zone.test apex", probe("zone.test"), lambda g: "2.2.2.2" in g["ips"])
chk("domain:zone.test subdomain a.b.zone.test", probe("a.b.zone.test"), lambda g: "2.2.2.2" in g["ips"])
chk("domain boundary notzone.test (no match)", probe("notzone.test"), lambda g: "2.2.2.2" not in g["ips"])
chk("domain boundary zone.test.evil.com (no match)", probe("zone.test.evil.com"), lambda g: "2.2.2.2" not in g["ips"])
chk("keyword:tracker substring my-tracker.example", probe("my-tracker.example"), lambda g: "4.4.4.4" in g["ips"])
chk("keyword boundary unrelated.example (no match)", probe("unrelated.example"), lambda g: "4.4.4.4" not in g["ips"])
chk("regexp one-label a.wild.test", probe("a.wild.test"), lambda g: "3.3.3.3" in g["ips"])
chk("regexp NOT apex wild.test", probe("wild.test"), lambda g: "3.3.3.3" not in g["ips"])
chk("regexp NOT two-label a.b.wild.test", probe("a.b.wild.test"), lambda g: "3.3.3.3" not in g["ips"])

print("=== Ruleset tag: expressions routed to fixed-answer servers ===")
chk("tag:cn,!gfw  bilibili.com (domain)", probe("bilibili.com"), lambda g: "5.5.5.5" in g["ips"])
chk("tag:cn (domain) sub.bilibili.com", probe("sub.bilibili.com"), lambda g: "5.5.5.5" in g["ips"])
chk("tag:cn (full) exactcn.test", probe("exactcn.test"), lambda g: "5.5.5.5" in g["ips"])
chk("tag:cn (full) NOT sub.exactcn.test", probe("sub.exactcn.test"), lambda g: "5.5.5.5" not in g["ips"])
chk("tag:cn (regexp) x.starcn.test", probe("x.starcn.test"), lambda g: "5.5.5.5" in g["ips"])
chk("tag:cn (regexp boundary) a.b.starcn.test", probe("a.b.starcn.test"), lambda g: "5.5.5.5" not in g["ips"])
chk("tag:cn (keyword) my-cnkeyword.net", probe("my-cnkeyword.net"), lambda g: "5.5.5.5" in g["ips"])
chk("tag:cn,!gfw EXCLUDES gfw: both-cn-gfw.test", probe("both-cn-gfw.test"), lambda g: "5.5.5.5" not in g["ips"])
chk("tag:ads -> NXDOMAIN  ads.doubleclick.net", probe("ads.doubleclick.net"), lambda g: g["rcode"]==3 and g["source"]=="upstream")

print("=== PRECEDENCE ===")
chk("first rule wins: full:both.test (6.6.6.6, not tag 5.5.5.5)", probe("both.test"), lambda g: "6.6.6.6" in g["ips"])
chk("domain-pattern matcher beats a later tag rule (pinorder)", probe("pinorder.test"), lambda g: g["upstream"]=="pinned")

print("=== RULE routing (fixed-answer rule miss -> forwarding rules) ===")
# both-cn-gfw.test: the tag:cn,!gfw fixed-answer rule excludes it (gfw) -> falls through to domestic(cn)
chk("rule domestic: both-cn-gfw.test (cn, gfw)", probe("both-cn-gfw.test"), lambda g: g["upstream"]=="domestic")
chk("rule overseas: blocked.com (gfw, not cn)", probe("blocked.com"), lambda g: g["upstream"]=="overseas")
chk("rule apple-rule: store.apple.com", probe("store.apple.com"), lambda g: g["upstream"]=="apple-rule")
chk("rule noncn(!cn): random-uncat.example", probe("random-uncat.example"), lambda g: g["upstream"]=="noncn")

print("=== NORMALIZATION ===")
chk("case-insensitive FULL:EXACT.TEST", probe("EXACT.TEST"), lambda g: "1.1.1.1" in g["ips"])
chk("case-insensitive BiLiBiLi.CoM (tag cn domain)", probe("BiLiBiLi.CoM"), lambda g: "5.5.5.5" in g["ips"])

print("=== RESPONSE RETRY ===")
chk("retry: NXDOMAIN -> SERVFAIL -> trusted A", probe("retry.test"), lambda g: "8.8.8.8" in g["ips"] and g["source"]=="forwarded")

print("\n=== %d passed, %d failed ===" % (passed, failed))
