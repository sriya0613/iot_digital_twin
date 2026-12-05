#!/usr/bin/env python3 -I
"""(a) benign test-window flag rate by benign episode type (manifest note); (b) random forest in place of the
XGB+SGD fusion inside the risk formula: band rates per class on the test sessions."""
import json, os, re, sys
from collections import defaultdict
import numpy as np
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [ROOT, os.path.join(ROOT, "experiments"), os.path.join(ROOT, "scripts")]
from common import FEATURE_ORDER_V2 as F
from split_utils import load_session_split
from threat_model_v3 import HybridModel
import core as C
where = load_session_split(os.path.join(ROOT, "data/session_split.json"))
for a, b in json.load(open(os.path.join(ROOT, "data/session_substitutions.json")))["substitutions"].items(): where[b] = where.pop(a)
note = {}
for l in open(os.path.join(ROOT, "data/run_manifest.jsonl")):
    m = json.loads(l); note[m["run_id"]] = m.get("note", "")
rows = [json.loads(l) for l in open(os.path.join(ROOT, "data/dataset_v4_sessions.jsonl"))]
rng = json.load(open(os.path.join(ROOT, "data/dataset_v4.jsonl.scaler.json")))["ranges"]
lo = np.array([rng[k][0] for k in F]); hi = np.array([rng[k][1] for k in F])
sc = json.load(open(os.path.join(ROOT, "models_v4/scaler.json")))["ranges"]
l0 = np.array([sc[k][0] for k in F]); h0 = np.array([sc[k][1] for k in F])
raw = np.array([[r["features"][k] for k in F] for r in rows]) * (hi - lo) + lo
X = np.where(h0 > l0, np.clip((raw - l0) / np.where(h0 > l0, h0 - l0, 1), 0, 1), 0.0)
part = np.array([where.get(r["session_id"], "none") for r in rows]); lab = np.array([r["label"] for r in rows])
acl = np.array([r.get("attack_class") or "" for r in rows]); sup = np.isin(lab, ["benign", "malware"])
y = ((lab == "malware") | (acl != "")).astype(int); cls = np.where(y == 1, acl, "benign")
tr = np.where(sup & (part == "train"))[0]; te = np.where(sup & (part == "test"))[0]
hm = HybridModel.load(os.path.join(ROOT, "models_v4"))
O = [hm.assess(x, explain=False) for x in X[te]]
out = {}
# (a)
bt = defaultdict(lambda: [0, 0, 0])
for k, i in enumerate(te):
    if cls[i] != "benign": continue
    n = note.get(rows[i].get("run_id") or "", "")
    m = re.search(r"benign-(\w+)", n); t = m.group(1) if m else "between episodes"
    b = bt[t]; b[0] += 1; b[1] += O[k]["threat_probability"] >= 0.15; b[2] += O[k]["risk_score"] >= 30
out["benign_flag_by_type"] = {t: {"windows": v[0], "flagged_label": round(v[1] / v[0], 3), "r_ge30": round(v[2] / v[0], 3)} for t, v in bt.items()}
# (b)
SEV = {"scan": 0.4, "bruteforce": 0.7, "dos": 0.9, "beacon": 0.5}
f = C.DETECTORS["Random forest"].fit(X[tr], y[tr], cls[tr], F); crf = f(X[te])
res = {}
for name, cc in (("deployed fusion", np.array([o["threat_probability"] for o in O])), ("random forest", crf)):
    rr = []
    for k, o in enumerate(O):
        c = float(cc[k]); a = o["anomaly_score"]; k_ = o.get("attack_class")
        if k_ not in SEV:  # deployed head only reports a class when c>=0.15: query it directly
            k_ = hm.core.classify(X[te][k]) if hasattr(hm.core, "classify") else None
        v = SEV.get(k_, 0.0) if c >= 0.15 else 0.0
        rr.append(round(100 * (0.5 * c + 0.2 * a + 0.3 * v * c)))
    rr = np.array(rr)
    res[name] = {c: {"ge30": round(float((rr[cls[te] == c] >= 30).mean()), 3), "gt70": round(float((rr[cls[te] == c] > 70).mean()), 3)} for c in sorted(set(cls[te]))}
out["risk_bands_rf_vs_fusion"] = res
json.dump(out, open(os.path.join(ROOT, "reports/review/benign_type_rf_risk.json"), "w"), indent=1); print(json.dumps(out, indent=1))
