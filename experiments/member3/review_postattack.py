#!/usr/bin/env python3 -I
"""experiments/member3/review_postattack.py — confound check: are benign windows shortly after an attack
episode flagged more often than other benign windows? (residual host state vs traffic).
    python3 -I experiments/member3/review_postattack.py      -> reports/review/postattack.json"""
import json, os, sys
import numpy as np
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [ROOT, os.path.join(ROOT, "experiments"), os.path.join(ROOT, "scripts")]
from common import FEATURE_ORDER_V2 as F
from split_utils import load_session_split
from threat_model_v3 import HybridModel
where = load_session_split(os.path.join(ROOT, "data/session_split.json"))
for a, b in json.load(open(os.path.join(ROOT, "data/session_substitutions.json")))["substitutions"].items():
    where[b] = where.pop(a)
rows = [json.loads(l) for l in open(os.path.join(ROOT, "data/dataset_v4_sessions.jsonl"))]
rng = json.load(open(os.path.join(ROOT, "data/dataset_v4.jsonl.scaler.json")))["ranges"]
lo = np.array([rng[k][0] for k in F]); hi = np.array([rng[k][1] for k in F])
raw = np.array([[r["features"][k] for k in F] for r in rows]) * (hi - lo) + lo
sc = json.load(open(os.path.join(ROOT, "models_v4/scaler.json")))["ranges"]
l0 = np.array([sc[k][0] for k in F]); h0 = np.array([sc[k][1] for k in F])
X = np.where(h0 > l0, np.clip((raw - l0) / np.where(h0 > l0, h0 - l0, 1), 0, 1), 0.0)
hm = HybridModel.load(os.path.join(ROOT, "models_v4"))
out = {}
for part in ("test", "val", "train"):
    bins = {"<=30s": [0, 0, 0], "30-120s": [0, 0, 0], ">120s / none": [0, 0, 0]}
    for s in sorted({r["session_id"] for r in rows if where.get(r["session_id"]) == part}):
        ii = [i for i, r in enumerate(rows) if r["session_id"] == s]
        att_end = sorted(rows[i]["window_end_epoch"] for i in ii if rows[i]["label"] == "malware" or rows[i].get("attack_class"))
        for i in ii:
            r = rows[i]
            if r["label"] != "benign" or r.get("attack_class"): continue
            prev = [e for e in att_end if e <= r["window_start_epoch"] + 1e-6]
            dt = r["window_start_epoch"] - prev[-1] if prev else None
            k = "<=30s" if dt is not None and dt <= 30 else ("30-120s" if dt is not None and dt <= 120 else ">120s / none")
            o = hm.assess(X[i], explain=False)
            bins[k][0] += 1; bins[k][1] += int(o["threat_probability"] >= 0.15); bins[k][2] += int(o["risk_score"] >= 30)
    out[part] = {k: {"benign_windows": v[0], "fpr_label_0.15": round(v[1] / v[0], 3) if v[0] else None,
                     "share_risk_ge30": round(v[2] / v[0], 3) if v[0] else None} for k, v in bins.items()}
os.makedirs(os.path.join(ROOT, "reports/review"), exist_ok=True)
json.dump(out, open(os.path.join(ROOT, "reports/review/postattack.json"), "w"), indent=1)
print(json.dumps(out, indent=1))
