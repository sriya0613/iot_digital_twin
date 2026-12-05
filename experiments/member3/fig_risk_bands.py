#!/usr/bin/env python3 -I
"""Fig: risk-score distribution of test windows per class with the policy bands (frozen model)."""
import json, os, sys
import numpy as np
import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [ROOT, os.path.join(ROOT, "experiments"), os.path.join(ROOT, "scripts")]
from common import FEATURE_ORDER_V2 as F
from split_utils import load_session_split
from threat_model_v3 import HybridModel
where = load_session_split(os.path.join(ROOT, "data/session_split.json"))
for a, b in json.load(open(os.path.join(ROOT, "data/session_substitutions.json")))["substitutions"].items(): where[b] = where.pop(a)
rows = [r for r in (json.loads(l) for l in open(os.path.join(ROOT, "data/dataset_v4_sessions.jsonl")))
        if where.get(r["session_id"]) == "test" and r["label"] in ("benign", "malware")]
rng = json.load(open(os.path.join(ROOT, "data/dataset_v4.jsonl.scaler.json")))["ranges"]
lo = np.array([rng[k][0] for k in F]); hi = np.array([rng[k][1] for k in F])
sc = json.load(open(os.path.join(ROOT, "models_v4/scaler.json")))["ranges"]
l0 = np.array([sc[k][0] for k in F]); h0 = np.array([sc[k][1] for k in F])
raw = np.array([[r["features"][k] for k in F] for r in rows]) * (hi - lo) + lo
X = np.where(h0 > l0, np.clip((raw - l0) / np.where(h0 > l0, h0 - l0, 1), 0, 1), 0.0)
hm = HybridModel.load(os.path.join(ROOT, "models_v4"))
risk = np.array([hm.assess(x, explain=False)["risk_score"] for x in X], float)
cls = np.array([r.get("attack_class") or "benign" for r in rows])
order = [("benign", "Benign"), ("beacon", "Periodic req."), ("scan", "Scan"), ("bruteforce", "Brute force"), ("dos", "Flood")]
plt.rcParams.update({"font.family": "serif", "font.size": 8})
fig, ax = plt.subplots(figsize=(3.45, 2.1))
for y0, y1, c, t in ((0, 30, "#ffffff", "observe"), (30, 70, "#eeeeee", "rate-limit"), (70, 100, "#d9d9d9", "quarantine")):
    ax.axhspan(y0, y1, color=c, zorder=0); ax.text(5.45, (y0 + y1) / 2, t, rotation=90, va="center", ha="left", fontsize=6.5, color="#444")
ax.axhline(50, ls=":", lw=0.7, color="#666", zorder=1)
rs = np.random.RandomState(0)
for i, (k, lab) in enumerate(order):
    v = risk[cls == k]
    ax.scatter(i + 1 + rs.uniform(-0.28, 0.28, len(v)), v, s=3, color="#1f4e79", alpha=0.45, lw=0, zorder=2)
    ax.boxplot([v], positions=[i + 1], widths=0.55, showfliers=False, medianprops={"color": "#c0392b", "lw": 1},
               boxprops={"lw": 0.7}, whiskerprops={"lw": 0.7}, capprops={"lw": 0.7}, zorder=3)
ax.set_xticks(range(1, 6)); ax.set_xticklabels(["%s\n(%d)" % (l, (cls == k).sum()) for k, l in order], fontsize=6.5)
ax.set_xlim(0.4, 5.75); ax.set_ylim(0, 100); ax.set_ylabel("Risk score $r$")
for s in ("top", "right"): ax.spines[s].set_visible(False)
fig.tight_layout(pad=0.2)
fig.savefig(os.path.join(ROOT, "reports/paper/fig/risk_bands.pdf")); fig.savefig(os.path.join(ROOT, "reports/paper/fig/risk_bands.png"), dpi=300)
print({k: [float(np.percentile(risk[cls == k], q)) for q in (50, 90)] for k, _ in order})
