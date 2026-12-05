#!/usr/bin/env python3 -I
"""experiments/member3/review_offline.py — offline analyses requested in the review (items 9-14, 17, 18).

    python3 -I experiments/member3/review_offline.py --e9 <E9 dir> --e10 <E10 dir> --out reports/review

Uses only dataset_v4 (pre-registered split + substitutions), the frozen models_v4, and recorded live data.
Run with the deployed library versions (scikit-learn 1.7.2, xgboost 3.2.0).
"""
import argparse, csv, json, math, os, sys
from collections import Counter, defaultdict
import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [ROOT, os.path.join(ROOT, "experiments"), os.path.join(ROOT, "scripts")]
from common import FEATURE_ORDER_V2 as F  # noqa: E402
from split_utils import load_session_split  # noqa: E402
from threat_model_v3 import HybridModel  # noqa: E402
from train_final import metrics  # noqa: E402
from sklearn.metrics import roc_auc_score, average_precision_score  # noqa: E402
import core as C  # noqa: E402

ap = argparse.ArgumentParser(); ap.add_argument("--e9"); ap.add_argument("--e10"); ap.add_argument("--out", default="reports/review")
A = ap.parse_args(); os.makedirs(A.out, exist_ok=True)
R = {}

# ---------------- data, exactly as train_final.py
where = load_session_split(os.path.join(ROOT, "data/session_split.json"))
for a, b in json.load(open(os.path.join(ROOT, "data/session_substitutions.json")))["substitutions"].items():
    where[b] = where.pop(a)
rows = [json.loads(l) for l in open(os.path.join(ROOT, "data/dataset_v4_sessions.jsonl"))]
rng = json.load(open(os.path.join(ROOT, "data/dataset_v4.jsonl.scaler.json")))["ranges"]
lo = np.array([rng[k][0] for k in F]); hi = np.array([rng[k][1] for k in F])
raw = np.array([[r["features"][k] for k in F] for r in rows]) * (hi - lo) + lo
part = np.array([where.get(r.get("session_id"), "none") for r in rows]); sess = np.array([r.get("session_id") for r in rows], object)
lab = np.array([r["label"] for r in rows]); acl = np.array([r.get("attack_class") or "" for r in rows])
rid = np.array([r.get("run_id") or "" for r in rows], object)
y = ((lab == "malware") | (acl != "")).astype(int); cls = np.where(y == 1, acl, "benign"); sup = np.isin(lab, ["benign", "malware"])
sc = json.load(open(os.path.join(ROOT, "models_v4/scaler.json")))["ranges"]
l0 = np.array([sc[k][0] for k in F]); h0 = np.array([sc[k][1] for k in F])
X = np.where(h0 > l0, np.clip((raw - l0) / np.where(h0 > l0, h0 - l0, 1), 0, 1), 0.0)
I = lambda p: np.where(sup & (part == p))[0]
tr, va, te = I("train"), I("val"), I("test")

# ---------------- deployed model, as frozen
hm = HybridModel.load(os.path.join(ROOT, "models_v4"))
def score(m, ii):
    out = [m.assess(x, explain=False) for x in X[ii]]
    return np.array([o["threat_probability"] for o in out]), np.array([o["risk_score"] for o in out], float), out
c_te, r_te, o_te = score(hm, te); c_va, r_va, _ = score(hm, va)
R["deployed_check"] = {"test": metrics(y[te], c_te >= 0.15), "val": metrics(y[va], c_va >= 0.15)}

# ---------------- item 9: detection at the operating points the response uses
def op(rr, thr, strict=False):
    pred = rr > thr if strict else rr >= thr
    m = metrics(y[te], pred); per = {c: round(float(pred[cls[te] == c].mean()), 3) for c in sorted(set(cls[te]))}
    return {"overall": m, "share_flagged_by_class": per}
R["operating_points"] = {"r>=30 (any action)": op(r_te, 30), "r>70 (quarantine)": op(r_te, 70, True)}

# ---------------- item 12: uncertainty — block bootstrap over episodes (run_id) within the test sessions
blocks = defaultdict(list)
for k, i in enumerate(te):
    blocks[(sess[i], rid[i] or ("w%d" % i))].append(k)
keys = list(blocks); rs = np.random.RandomState(0); B = []
for _ in range(2000):
    pick = [keys[j] for j in rs.randint(0, len(keys), len(keys))]
    idx = np.concatenate([blocks[k] for k in pick])
    B.append(metrics(y[te][idx], c_te[idx] >= 0.15)["mcc"])
R["mcc_bootstrap"] = {"pooled_mcc": R["deployed_check"]["test"]["mcc"], "ci95": [round(float(np.percentile(B, 2.5)), 3), round(float(np.percentile(B, 97.5)), 3)],
                      "blocks": len(keys), "method": "episode-block bootstrap within test sessions, 2000 resamples"}

# ---------------- item 10/13: fair comparison — threshold from validation at a common FPR + AUCs
TARGET_FPR = float(metrics(y[va], c_va >= 0.15)["fpr"])          # the deployed model's validation FPR
def at_val_fpr(sv, st):
    cand = np.unique(sv); best = None
    for t in cand:
        f = float(((sv >= t) & (y[va] == 0)).sum()) / max(1, (y[va] == 0).sum())
        if f <= TARGET_FPR and (best is None or t < best):
            best = t
    best = best if best is not None else cand.max() + 1e-9
    m = metrics(y[te], st >= best)
    return {"thr": float(best), "test": m, "roc_auc": round(float(roc_auc_score(y[te], st)), 3), "pr_auc": round(float(average_precision_score(y[te], st)), 3)}
cmp_ = {"Deployed hybrid (all 45)": at_val_fpr(c_va, c_te)}
for name, det in C.DETECTORS.items():
    try:
        f = det.fit(X[tr], y[tr], cls[tr], F); cmp_[name] = at_val_fpr(f(X[va]), f(X[te]))
    except Exception as e:  # noqa: BLE001
        cmp_[name] = {"error": str(e)}
for name, feats in (("Hybrid, network (28)", F[:28]), ("Hybrid, network+syscall (39)", F[:39])):
    ix = [F.index(f) for f in feats]
    m = HybridModel(feature_order=list(feats)).fit(X[tr][:, ix], y[tr], cls[tr], augment=True)
    sv = np.array([m.core.assess(x, explain=False)["threat_probability"] for x in X[va][:, ix]])
    st = np.array([m.core.assess(x, explain=False)["threat_probability"] for x in X[te][:, ix]])
    cmp_[name] = at_val_fpr(sv, st)
R["comparison_common_val_fpr"] = {"target_val_fpr": round(TARGET_FPR, 4), "detectors": cmp_}

# ---------------- item 11: risk-formula ablation (anomaly term)
def risk_variant(out, mode):
    rr = []
    for o in out:
        c = o["threat_probability"]; a = o["anomaly_score"]; v = o["risk_components"]["severity"]
        a = 0.0 if mode == "a=0" else (0.5 if mode == "a=0.5" else a)
        rr.append(int(round(100 * min(1, max(0, 0.5 * c + 0.2 * a + 0.3 * v * c)))))
    return np.array(rr, float)
abl = {}
for mode in ("deployed", "a=0", "a=0.5"):
    rr = risk_variant(o_te, mode)
    abl[mode] = {c: {"ge30": round(float((rr[cls[te] == c] >= 30).mean()), 3), "gt70": round(float((rr[cls[te] == c] > 70).mean()), 3)} for c in sorted(set(cls[te]))}
R["risk_ablation"] = abl

# ---------------- item 14: label noise in periodic-request windows
ih = F.index("n_http"); bea = np.where(sup & (cls == "beacon"))[0]
R["beacon_label_noise"] = {"windows": int(len(bea)), "no_http_packet": int((raw[bea, ih] == 0).sum()),
                           "share_no_http": round(float((raw[bea, ih] == 0).mean()), 3),
                           "test_share_no_http": round(float((raw[np.intersect1d(bea, te), ih] == 0).mean()), 3)}
bt = [k for k, i in enumerate(te) if cls[i] == "beacon"]
hit = c_te[bt] >= 0.15; nohttp = raw[te[bt], ih] == 0
R["beacon_label_noise"]["test_recall_with_http"] = round(float(hit[~nohttp].mean()), 3) if (~nohttp).any() else None
R["beacon_label_noise"]["test_recall_without_http"] = round(float(hit[nohttp].mean()), 3) if nohttp.any() else None

# ---------------- item 15: constant features
R["constant_features_scaled"] = {k: float(X[sup][:, F.index(k)].max()) for k in F if len(set(raw[sup][:, F.index(k)])) == 1}

# ---------------- item 17: E9 — which benign traffic reached the rate-limit band
if A.e9:
    al = [json.loads(l) for l in open(os.path.join(A.e9, "alerts.jsonl")) if '"risk_score"' in l]
    eps = list(csv.DictReader(open(os.path.join(A.e9, "benign.csv"))))
    eps = [(float(e["t_start"]), float(e["t_end"]), e["kind"]) for e in eps]
    def kind(t0, t1):
        for s, e, k in eps:
            if min(t1, e) - max(t0, s) > 0:
                return k
        return "between episodes"
    tot, hi_ = Counter(), Counter()
    for a in al:
        k = kind(a["window_start_epoch"], a["window_end_epoch"]); tot[k] += 1
        if a["risk_score"] >= 30:
            hi_[k] += 1
    R["e9_ratelimit_by_traffic"] = {k: {"windows": tot[k], "ge30": hi_[k], "share": round(hi_[k] / tot[k], 3)} for k in tot}
    top = Counter(); n = 0
    for a in al:
        if a["risk_score"] >= 30 and a.get("explanation"):
            top[a["explanation"][0]["feature"]] += 1; n += 1
    R["e9_top_feature_in_ratelimit_windows"] = {k: round(v / n, 3) for k, v in top.most_common(6)}
    rr = np.array([a["risk_score"] for a in al]); R["e9_risk_hist"] = {"ge30": int((rr >= 30).sum()), "ge50": int((rr >= 50).sum()), "ge60": int((rr >= 60).sum()), "ge65": int((rr >= 65).sum()), "max": int(rr.max())}

# ---------------- item 18: tau_r sensitivity
ph = []
by = defaultdict(list)
for i in np.where(np.isin(part, ["train", "val"]))[0]:
    by[sess[i]].append(i)
for s, ii in by.items():
    run = [i for i in sorted(ii, key=lambda i: rows[i]["window_start_epoch"]) if lab[i] == "healing"]
    grp, cur = [], []
    for i in run:
        if cur and rows[i]["window_start_epoch"] - rows[cur[-1]]["window_start_epoch"] > 10:
            grp.append(cur); cur = []
        cur.append(i)
    if cur: grp.append(cur)
    for g in grp:
        ph.append([hm.assess(X[i], explain=False)["risk_score"] for i in g[-12:]])
def false_reinf(tau):
    return sum(any(w[j] > tau and w[j + 1] > tau for j in range(len(w) - 1)) for w in ph)
sens = {}
if A.e10:
    al = [json.loads(l) for l in open(os.path.join(A.e10, "alerts.jsonl")) if '"risk_score"' in l]
    trials = list(csv.DictReader(open(os.path.join(A.e10, "trials.csv"))))
    for tau in (40, 50, 60, 70, 80):
        caught = 0
        for t in trials:
            if not t.get("t_reattack"):
                continue
            ra, rc = float(t["t_reattack"]), float(t["t_recontained"] or 0) + 30
            w = [a["risk_score"] for a in sorted(al, key=lambda a: a["window_start_epoch"]) if ra - 5 <= a["window_start_epoch"] <= rc]
            caught += any(w[j] > tau and w[j + 1] > tau for j in range(len(w) - 1))
        sens[tau] = {"reattacks_caught_of_15": caught, "false_reinfection_heals_of_%d" % len(ph): false_reinf(tau)}
else:
    sens = {tau: {"false_reinfection_heals_of_%d" % len(ph): false_reinf(tau)} for tau in (40, 50, 60, 70, 80)}
R["tau_r_sensitivity"] = sens

json.dump(R, open(os.path.join(A.out, "review_offline.json"), "w"), indent=1, default=str)
print(json.dumps(R, indent=1, default=str))
