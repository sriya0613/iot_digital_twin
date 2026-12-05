#!/usr/bin/env python3 -I
"""experiments/member3/analyze.py — numbers for the paper from the live runs (E7, E8, E9/E14, E10).

    python3 -I experiments/member3/analyze.py e9  reports/member3/E9_<time>
    python3 -I experiments/member3/analyze.py e7  reports/member3/E7_<time>
    python3 -I experiments/member3/analyze.py e10 reports/member3/E10_<time>
    python3 -I experiments/member3/analyze.py e8  reports/member3/E7_<time> reports/member3/E9_<time>

Each writes <dir>/summary.json and prints a short table. Only recorded data is used.
"""
import csv
import glob
import json
import math
import os
import sqlite3
import statistics as st
import sys
from collections import Counter, defaultdict

WIN = 5.0
ACTS = ("rate_limit", "quarantine_and_heal", "quarantine")


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n; d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (round(max(0, c - h), 3), round(min(1, c + h), 3))


def pct(xs, q):
    xs = sorted(xs)
    if not xs:
        return None
    k = (len(xs) - 1) * q; f = math.floor(k); c = math.ceil(k)
    return xs[f] if f == c else xs[f] + (xs[c] - xs[f]) * (k - f)


def q(db, sql, args=()):
    con = sqlite3.connect(db)
    try:
        return con.execute(sql, args).fetchall()
    finally:
        con.close()


def load_alerts(d):
    out = []
    for l in open(os.path.join(d, "alerts.jsonl")):
        try:
            a = json.loads(l)
        except ValueError:
            continue
        if a.get("type", "alert") != "alert" and "risk_score" not in a:
            continue
        if "risk_score" in a:
            out.append(a)
    return out


def rnd(x, n=1):
    return None if x is None else round(x, n)


# ---------------------------------------------------------------------------------------------- E9 + E14
def e9(d):
    db = os.path.join(d, "threat.db")
    al = load_alerts(d)
    t0 = min(a["window_start_epoch"] for a in al); t1 = max(a["window_end_epoch"] for a in al)
    hours = (t1 - t0) / 3600.0
    acts = Counter(r[0] for r in q(db, "SELECT action FROM actions"))
    cont = q(db, "SELECT action, ok, verified, seconds FROM containment")
    heals = q(db, "SELECT ok, restore_seconds, verify_status FROM heals")
    holds = q(db, "SELECT kind, reason FROM escalations")
    lat = [a["emitted_at_epoch"] - a["window_end_epoch"] for a in al if a.get("emitted_at_epoch") and a.get("window_end_epoch")]
    risks = [a["risk_score"] for a in al]
    out = {"hours": round(hours, 2), "windows": len(al),
           "actions": dict(acts),
           "rate_limit_decisions_per_h": round(acts.get("rate_limit", 0) / hours, 2),
           "quarantine_decisions_per_h": round(sum(acts.get(k, 0) for k in ("quarantine_and_heal", "quarantine")) / hours, 3),
           "containment_events": dict(Counter(c[0] for c in cont)),
           "heals": len(heals), "heals_per_h": round(len(heals) / hours, 3), "holds": [list(h) for h in holds],
           "windows_risk_ge30": sum(r >= 30 for r in risks), "windows_risk_gt70": sum(r > 70 for r in risks),
           "max_risk": max(risks), "p99_risk": pct(risks, 0.99),
           "detector_latency_s": {"median": rnd(pct(lat, .5), 3), "p95": rnd(pct(lat, .95), 3), "max": rnd(max(lat) if lat else None, 3)}}
    # E14 overhead
    ov = list(csv.DictReader(open(os.path.join(d, "overhead.csv"))))
    if ov:
        o = {}
        for comp in ("detector", "stream", "engine", "qemu"):
            cpu = [float(r["cpu_" + comp]) for r in ov]; rss = [float(r["rss_%s_kb" % comp]) / 1024 for r in ov]
            o[comp] = {"cpu_mean_pct": rnd(st.mean(cpu)), "cpu_p95_pct": rnd(pct(cpu, .95)), "rss_mean_mb": rnd(st.mean(rss)), "rss_max_mb": rnd(max(rss))}
        o["samples"] = len(ov); o["load1_mean"] = rnd(st.mean(float(r["load1"]) for r in ov), 2)
        o["mem_avail_min_mb"] = rnd(min(float(r["mem_avail_kb"]) for r in ov) / 1024, 0)
        out["overhead"] = o
    json.dump(out, open(os.path.join(d, "summary.json"), "w"), indent=2)
    print(json.dumps(out, indent=2))


# ---------------------------------------------------------------------------------------------- E7
def e7(d):
    trials = list(csv.DictReader(open(os.path.join(d, "trials.csv"))))
    samples = defaultdict(list)
    for r in csv.DictReader(open(os.path.join(d, "samples.csv"))):
        samples[r["trial"]].append((float(r["t"]), int(r["rules"]), int(r["atk"])))
    al = load_alerts(d)
    rows = []
    for t in trials:
        db = os.path.join(d, t["db"]); ts, te = float(t["t_traffic_start"]), float(t["t_traffic_end"])
        cont = q(db, "SELECT action, ok, verified, seconds, at_epoch FROM containment ORDER BY at_epoch")
        iso = [c for c in cont if c[0] in ("isolate", "quarantine") and c[1]]
        rl = [c for c in cont if c[0] == "rate_limit" and c[1]]
        heal = q(db, "SELECT ok, restore_seconds, verify_status, trigger_risk FROM heals ORDER BY id LIMIT 1")
        acts = Counter(r[0] for r in q(db, "SELECT action FROM actions"))
        smp = samples.get(t["trial"], [])
        first_rules = next((s[0] for s in smp if s[1] >= 12 and s[0] >= ts), None)
        rel = None
        if first_rules:
            rel = next((s[0] for s in smp if s[0] > first_rules and s[1] == 0), None)
        atk_in_q = [s[2] for s in smp if s[1] >= 12]
        first_alert = next((a for a in sorted(al, key=lambda a: a["window_start_epoch"])
                            if a["window_end_epoch"] > ts and a["window_start_epoch"] < te + 30 and a["risk_score"] >= 30), None)
        rows.append({
            "trial": int(t["trial"]), "class": t["class"], "outcome": t["outcome"],
            "contained": bool(iso), "rate_limited": bool(rl),
            "t_to_quarantine": rnd(iso[0][4] - ts) if iso else None,
            "t_to_first_action": rnd(min([c[4] for c in iso + rl]) - ts) if iso or rl else None,
            "t_to_first_alert_ge30": rnd(first_alert["emitted_at_epoch"] - ts) if first_alert else None,
            "rule_install_s": rnd(iso[0][3], 3) if iso else None,
            "restore_s": rnd(heal[0][1]) if heal else None, "verify": heal[0][2] if heal else None,
            "trigger_risk": heal[0][3] if heal else None,
            "quarantine_to_release_s": rnd(rel - first_rules) if rel else None,
            "attacker_reach_while_quarantined": "%d/%d" % (sum(atk_in_q), len(atk_in_q)),
            "actions": dict(acts)})
    by = defaultdict(list)
    for r in rows:
        by[r["class"]].append(r)
    summ = {}
    for c, rs in sorted(by.items()):
        n = len(rs); k = sum(r["contained"] for r in rs); a = sum(r["contained"] or r["rate_limited"] for r in rs)
        tq = [r["t_to_quarantine"] for r in rs if r["t_to_quarantine"] is not None]
        rs_ = [r["restore_s"] for r in rs if r["restore_s"] is not None]
        rr = [r["quarantine_to_release_s"] for r in rs if r["quarantine_to_release_s"] is not None]
        reach = [tuple(map(int, r["attacker_reach_while_quarantined"].split("/"))) for r in rs]
        summ[c] = {"n": n, "quarantined": k, "quarantined_ci95": wilson(k, n), "any_action": a, "any_action_ci95": wilson(a, n),
                   "verified_heals": sum(r["verify"] == "verified" for r in rs),
                   "outcomes": dict(Counter(r["outcome"] for r in rs)),
                   "t_to_quarantine_s": {"median": rnd(pct(tq, .5)), "p95": rnd(pct(tq, .95)), "min": rnd(min(tq)) if tq else None, "max": rnd(max(tq)) if tq else None},
                   "restore_s": {"median": rnd(pct(rs_, .5)), "min": rnd(min(rs_)) if rs_ else None, "max": rnd(max(rs_)) if rs_ else None},
                   "quarantine_to_release_s": {"median": rnd(pct(rr, .5)), "max": rnd(max(rr)) if rr else None},
                   "attacker_reach_while_quarantined": "%d/%d" % (sum(x[0] for x in reach), sum(x[1] for x in reach))}
    inst = [r["rule_install_s"] for r in rows if r["rule_install_s"] is not None]
    out = {"trials": len(rows), "by_class": summ,
           "rule_install_s": {"median": rnd(pct(inst, .5), 3), "max": rnd(max(inst), 3) if inst else None}, "rows": rows}
    json.dump(out, open(os.path.join(d, "summary.json"), "w"), indent=2)
    print("%-11s %3s %12s %10s %8s %16s %10s %9s" % ("class", "n", "quarantined", "any action", "verified", "t->quar med[min,max]", "restore", "atk reach"))
    for c, v in summ.items():
        t = v["t_to_quarantine_s"]
        print("%-11s %3d %5d %-6s %4d/%-5d %4d/%-3d %6s [%s,%s] %10s %9s" % (c, v["n"], v["quarantined"], "", v["any_action"], v["n"],
              v["verified_heals"], v["n"], t["median"], t["min"], t["max"], v["restore_s"]["median"], v["attacker_reach_while_quarantined"]))


# ---------------------------------------------------------------------------------------------- E10
def e10(d):
    rows = list(csv.DictReader(open(os.path.join(d, "trials.csv"))))
    by = defaultdict(list)
    for r in rows:
        by[r["delay_s"]].append(r)
    summ = {}
    for dl, rs in sorted(by.items(), key=lambda x: int(x[0])):
        caught = [r for r in rs if r["caught_by"] not in ("missed", "first_attack_not_healed")]
        valid = [r for r in rs if r["caught_by"] != "first_attack_not_healed"]
        tr = [float(r["t_recontained"]) - float(r["t_reattack"]) for r in caught if r["t_recontained"]]
        summ[dl] = {"n": len(valid), "caught": len(caught), "ci95": wilson(len(caught), len(valid)),
                    "by": dict(Counter(r["caught_by"] for r in rs)),
                    "t_recontain_s": {"median": rnd(pct(tr, .5)), "min": rnd(min(tr)) if tr else None, "max": rnd(max(tr)) if tr else None}}
    json.dump(summ, open(os.path.join(d, "summary.json"), "w"), indent=2)
    print(json.dumps(summ, indent=2))


# ---------------------------------------------------------------------------------------------- E8
def e8(d7, d9):
    """Response-policy baselines replayed on the recorded risk streams (no new runs): for each policy,
    how many E7 attack trials it would act on / quarantine, and how many false actions per hour it takes on
    the E9 benign stream. Policies differ in thresholds and in requiring consecutive windows."""
    trials = list(csv.DictReader(open(os.path.join(d7, "trials.csv"))))
    a7 = sorted(load_alerts(d7), key=lambda a: a["window_start_epoch"])
    a9 = sorted(load_alerts(d9), key=lambda a: a["window_start_epoch"])
    hours9 = (a9[-1]["window_end_epoch"] - a9[0]["window_start_epoch"]) / 3600.0
    policies = {"deployed (act r>=30, quarantine r>70)": (30, 70, 1),
                "quarantine only (r>70)": (None, 70, 1),
                "rate-limit only (r>=30)": (30, None, 1),
                "strict (quarantine r>50)": (30, 50, 1),
                "2 consecutive windows (r>70)": (30, 70, 2),
                "quarantine r>90": (30, 90, 1)}

    def hit(a, thr):
        return a["risk_score"] >= thr if thr == 30 else a["risk_score"] > thr

    def fires(stream, thr, k):
        run = 0
        for a in stream:
            run = run + 1 if hit(a, thr) else 0
            if run >= k:
                return a
        return None

    def count_events(stream, thr, k, refractory=300):
        n = 0; run = 0; last = -1e18
        for a in stream:
            run = run + 1 if hit(a, thr) else 0
            if run >= k and a["window_start_epoch"] - last > refractory:
                n += 1; last = a["window_start_epoch"]; run = 0
        return n
    out = {}
    for name, (act, qt, k) in policies.items():
        res = defaultdict(lambda: {"n": 0, "acted": 0, "quarantined": 0, "t_quar": []})
        for t in trials:
            ts, te = float(t["t_traffic_start"]), float(t["t_traffic_end"])
            # only the windows before this trial's own response changed the traffic: up to the traffic end
            s = [a for a in a7 if a["window_end_epoch"] > ts and a["window_start_epoch"] < te]
            r = res[t["class"]]; r["n"] += 1
            fa = fires(s, act, 1) if act is not None else None
            fq = fires(s, qt, k) if qt is not None else None
            r["acted"] += bool(fa or fq); r["quarantined"] += bool(fq)
            if fq:
                r["t_quar"].append(fq["window_end_epoch"] - ts)
        fp_act = count_events(a9, act, 1) / hours9 if act is not None else 0.0
        fp_q = count_events(a9, qt, k) / hours9 if qt is not None else 0.0
        out[name] = {"by_class": {c: {"n": v["n"], "acted": v["acted"], "quarantined": v["quarantined"],
                                      "t_quar_median": rnd(pct(v["t_quar"], .5))} for c, v in res.items()},
                     "benign_rate_limits_per_h": round(fp_act, 2), "benign_quarantines_per_h": round(fp_q, 3)}
    json.dump(out, open(os.path.join(d7, "e8_policy_replay.json"), "w"), indent=2)
    for n, v in out.items():
        att = {c: "%d/%d" % (x["quarantined"], x["n"]) for c, x in v["by_class"].items() if c != "benign"}
        print("%-38s quarantined %s | benign: %.2f rate-limits/h, %.3f quarantines/h" % (n, att, v["benign_rate_limits_per_h"], v["benign_quarantines_per_h"]))


if __name__ == "__main__":
    cmd = sys.argv[1]
    {"e9": lambda: e9(sys.argv[2]), "e7": lambda: e7(sys.argv[2]), "e10": lambda: e10(sys.argv[2]),
     "e8": lambda: e8(sys.argv[2], sys.argv[3])}[cmd]()
