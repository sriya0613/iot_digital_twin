#!/usr/bin/env python3 -I
"""Is the high benign flag rate away from attacks a boot transient? Benign test/val windows by minutes since the
session's first window (twin restarted at session start), label threshold 0.15 and r>=30."""
import json, os, sys
import numpy as np
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [ROOT, os.path.join(ROOT, "experiments"), os.path.join(ROOT, "scripts")]
from common import FEATURE_ORDER_V2 as F
from split_utils import load_session_split
from threat_model_v3 import HybridModel
where = load_session_split(os.path.join(ROOT, "data/session_split.json"))
for a, b in json.load(open(os.path.join(ROOT, "data/session_substitutions.json")))["substitutions"].items(): where[b] = where.pop(a)
rows = [json.loads(l) for l in open(os.path.join(ROOT, "data/dataset_v4_sessions.jsonl"))]
rng = json.load(open(os.path.join(ROOT, "data/dataset_v4.jsonl.scaler.json")))["ranges"]
lo = np.array([rng[k][0] for k in F]); hi = np.array([rng[k][1] for k in F])
sc = json.load(open(os.path.join(ROOT, "models_v4/scaler.json")))["ranges"]
l0 = np.array([sc[k][0] for k in F]); h0 = np.array([sc[k][1] for k in F])
hm = HybridModel.load(os.path.join(ROOT, "models_v4"))
out = {}
for part in ("test", "val"):
    B = {}
    for s in sorted({r["session_id"] for r in rows if where.get(r["session_id"]) == part}):
        W = [r for r in rows if r["session_id"] == s]; t0 = min(r["window_start_epoch"] for r in W)
        first_att = min([r["window_start_epoch"] for r in W if r.get("attack_class")] or [1e18])
        for r in W:
            if r["label"] != "benign" or r.get("attack_class") or r["window_start_epoch"] >= first_att: continue
            m = (r["window_start_epoch"] - t0) / 60; k = "0-5 min" if m < 5 else ("5-10 min" if m < 10 else ">=10 min")
            x = np.array([r["features"][f] for f in F]) * (hi - lo) + lo
            x = np.where(h0 > l0, np.clip((x - l0) / np.where(h0 > l0, h0 - l0, 1), 0, 1), 0.0)
            o = hm.assess(x, explain=False); b = B.setdefault(k, [0, 0, 0])
            b[0] += 1; b[1] += o["threat_probability"] >= 0.15; b[2] += o["risk_score"] >= 30
    out[part] = {k: {"windows": v[0], "flagged": round(v[1] / v[0], 3), "r_ge30": round(v[2] / v[0], 3)} for k, v in sorted(B.items())}
json.dump(out, open(os.path.join(ROOT, "reports/review/boot_transient.json"), "w"), indent=1); print(json.dumps(out))
