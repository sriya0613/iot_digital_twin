#!/usr/bin/env python3 -I
"""experiments/member3/review_ratelimit_replay.py — OFFLINE REPLAY (not live): can a stricter rate-limit
entry rule cut benign rate-limit actions? Replays recorded risk streams (12-h benign run alerts + test
sessions scored by the frozen model) through rate-limit entry rules; quarantine (r > 70) is unchanged.
    python3 -I experiments/member3/review_ratelimit_replay.py <E9 dir>   -> reports/review/ratelimit_replay.json"""
import gzip, json, os, sys
from collections import defaultdict
import numpy as np
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [ROOT, os.path.join(ROOT, "experiments"), os.path.join(ROOT, "scripts")]
from common import FEATURE_ORDER_V2 as F
from split_utils import load_session_split
from threat_model_v3 import HybridModel

RULES = {"deployed (1 window >=30)": (1, 30), "2 consecutive >=30": (2, 30), "3 consecutive >=30": (3, 30),
         "hysteresis: enter >=40, stay >=30": (1, 40)}
def replay(risks, rule):
    """per-window state list: 'Q' quarantine trigger, 'R' rate-limited, '' none; and action starts."""
    k, enter = rule; run = 0; on = False; st = []; starts = []
    for i, r in enumerate(risks):
        if r > 70: st.append("Q"); run = 0; on = False; continue
        run = run + 1 if r >= 30 else 0
        if not on and r >= enter and run >= k: on = True; starts.append(i)
        elif on and r < 30: on = False
        st.append("R" if on else "")
    return st, starts

out = {}
# 12-h benign run
e9 = sys.argv[1]
p = os.path.join(e9, "alerts.jsonl.gz"); fh = gzip.open(p, "rt") if os.path.exists(p) else open(os.path.join(e9, "alerts.jsonl"))
A = sorted((json.loads(l) for l in fh if '"risk_score"' in l), key=lambda a: a["window_start_epoch"])
r9 = [a["risk_score"] for a in A]; hours = (A[-1]["window_end_epoch"] - A[0]["window_start_epoch"]) / 3600
out["12h_benign_run"] = {"hours": round(hours, 2), "windows": len(r9)}
for n, ru in RULES.items():
    _, s = replay(r9, ru); out["12h_benign_run"][n] = {"actions_per_hour": round(len(s) / hours, 1)}

# test sessions, frozen model
where = load_session_split(os.path.join(ROOT, "data/session_split.json"))
for a, b in json.load(open(os.path.join(ROOT, "data/session_substitutions.json")))["substitutions"].items():
    where[b] = where.pop(a)
rows = [json.loads(l) for l in open(os.path.join(ROOT, "data/dataset_v4_sessions.jsonl"))]
rng = json.load(open(os.path.join(ROOT, "data/dataset_v4.jsonl.scaler.json")))["ranges"]
lo = np.array([rng[k][0] for k in F]); hi = np.array([rng[k][1] for k in F])
sc = json.load(open(os.path.join(ROOT, "models_v4/scaler.json")))["ranges"]
l0 = np.array([sc[k][0] for k in F]); h0 = np.array([sc[k][1] for k in F])
hm = HybridModel.load(os.path.join(ROOT, "models_v4"))
res = {n: {"benign_actions": 0, "benign_hours": 0.0, "episodes": defaultdict(lambda: [0, 0, []])} for n in RULES}
for s in sorted({r["session_id"] for r in rows if where.get(r["session_id"]) == "test"}):
    W = sorted((r for r in rows if r["session_id"] == s), key=lambda r: r["window_start_epoch"])
    raw = np.array([[r["features"][k] for k in F] for r in W]) * (hi - lo) + lo
    X = np.where(h0 > l0, np.clip((raw - l0) / np.where(h0 > l0, h0 - l0, 1), 0, 1), 0.0)
    rr = [hm.assess(x, explain=False)["risk_score"] for x in X]
    ben = [r["label"] == "benign" and not r.get("attack_class") for r in W]
    for n, ru in RULES.items():
        st, starts = replay(rr, ru)
        res[n]["benign_actions"] += sum(1 for i in starts if ben[i])
        res[n]["benign_hours"] += sum(ben) * 5 / 3600
        ep = defaultdict(list)
        for i, r in enumerate(W):
            if r.get("attack_class"): ep[(r["attack_class"], r.get("run_id"))].append(i)
        for (c, _), ii in ep.items():
            e = res[n]["episodes"][c]; e[0] += 1
            hit = [j for j in ii if st[j]]
            if hit: e[1] += 1; e[2].append((hit[0] - ii[0]) * 5)
out["test_sessions"] = {n: {"benign_actions_per_hour": round(v["benign_actions"] / v["benign_hours"], 1),
                            "episodes_with_any_action": {c: "%d/%d" % (e[0] and e[1], e[0]) for c, e in v["episodes"].items()},
                            "median_s_to_first_action": {c: (float(np.median(e[2])) if e[2] else None) for c, e in v["episodes"].items()}}
                        for n, v in res.items()}
out["note"] = "offline replay of recorded risk streams; quarantine (r>70) unchanged; not a live result"
json.dump(out, open(os.path.join(ROOT, "reports/review/ratelimit_replay.json"), "w"), indent=1)
print(json.dumps(out, indent=1))
