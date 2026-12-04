#!/usr/bin/env python3 -I
"""scripts/train_final.py — MOD-01 final model, chosen and evaluated by session; IMP-12 + IMP-13 applied.

    python3 -I scripts/train_final.py data/dataset_v4_sessions.jsonl --out models_v4 --report reports/mod01

Steps (all decisions on train/val sessions; the test sessions are scored once, at the end):
  1. Windows labelled benign or malware only (IMP-12: unlabeled and healing are not benign).
  2. Sessions -> train / val / test from data/session_split.json (pre-registered 2026-11-21), with the spare
     substitutions in data/session_substitutions.json (the split file itself is never edited).
  3. IMP-13: min-max bounds refitted on the TRAINING sessions only (raw values recovered from the dataset's
     own scaler), applied to val/test and clipped to [0, 1]. Shipped with the model, listing its sessions.
  4. Detectors (experiments/core.py DETECTORS + the deployable HybridModel) fitted on train, scored on val.
     The deployed model is the HybridModel (the live loop loads it); its alert threshold is chosen on val
     (best MCC). Other detectors are reported for comparison only, at their fixed thresholds.
  5. Test sessions: per-session and pooled precision / recall / F1 / FPR / MCC and false alarms per hour.
  6. The frozen model = exactly the model evaluated (trained on train sessions only).
  7. Post-heal benign threshold (for IMP-07 / the verification rule): the frozen model's risk on windows
     labelled 'healing', on the post-grace part of each heal, and on benign windows after a heal (train + val).
"""
import argparse
import json
import math
import os
import sys
from collections import Counter, defaultdict

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "experiments"))
from common import FEATURE_ORDER_V2  # noqa: E402
from split_utils import load_session_split  # noqa: E402
from threat_model_v3 import HybridModel  # noqa: E402

WIN_S = 5.0


def mcc(tp, fp, fn, tn):
    d = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return (tp * tn - fp * fn) / d if d else 0.0


def metrics(y, pred):
    y, pred = np.asarray(y, int), np.asarray(pred, bool)
    tp = int((pred & (y == 1)).sum()); fp = int((pred & (y == 0)).sum())
    fn = int((~pred & (y == 1)).sum()); tn = int((~pred & (y == 0)).sum())
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": round(p, 4), "recall": round(r, 4),
            "f1": round(f, 4), "fpr": round(fpr, 4), "mcc": round(mcc(tp, fp, fn, tn), 4),
            "false_alarms_per_hour": round(fp / ((fp + tn) * WIN_S / 3600.0), 2) if fp + tn else 0.0}


def load_all(path):
    rows = [json.loads(l) for l in open(path) if l.strip()]
    rows.sort(key=lambda r: (str(r.get("session_id")), r["window_start_epoch"]))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset", help="merged dataset (<build>_sessions.jsonl, has session_id)")
    ap.add_argument("--scaler", help="scaler the dataset was built with (default <dataset without _sessions>.scaler.json)")
    ap.add_argument("--split", default=os.path.join(ROOT, "data", "session_split.json"))
    ap.add_argument("--subs", default=os.path.join(ROOT, "data", "session_substitutions.json"))
    ap.add_argument("--out", default=os.path.join(ROOT, "models_v4"))
    ap.add_argument("--report", default=os.path.join(ROOT, "reports", "mod01"))
    ap.add_argument("--no-compare", action="store_true", help="skip the comparison detectors (faster)")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True); os.makedirs(a.report, exist_ok=True)
    scaler_path = a.scaler or a.dataset.replace("_sessions.jsonl", ".jsonl") + ".scaler.json"

    # ---- split with substitutions
    where = load_session_split(a.split)
    subs = json.load(open(a.subs)) if os.path.exists(a.subs) else {}
    for failed, spare in subs.get("substitutions", {}).items():
        part = where.pop(failed)
        where[spare] = part
    parts = {p: sorted(s for s, q in where.items() if q == p) for p in ("train", "val", "test")}
    print("[split]", {p: v for p, v in parts.items()})

    rows = load_all(a.dataset)
    rng = json.load(open(scaler_path))["ranges"]
    lo = np.array([rng[k][0] for k in FEATURE_ORDER_V2]); hi = np.array([rng[k][1] for k in FEATURE_ORDER_V2])
    raw = np.array([[r["features"][k] for k in FEATURE_ORDER_V2] for r in rows], float) * (hi - lo) + lo
    sess = np.array([r.get("session_id") for r in rows], dtype=object)
    lab = np.array([r.get("label", "") for r in rows], dtype=object)
    acls = np.array([r.get("attack_class", "") or "" for r in rows], dtype=object)
    t0 = np.array([r["window_start_epoch"] for r in rows])
    part = np.array([where.get(s, "none") for s in sess], dtype=object)
    sup = np.isin(lab, ["benign", "malware"])                                  # IMP-12
    y = ((lab == "malware") | (acls != "")).astype(int)
    cls = np.where(y == 1, acls, "benign")
    missing = [s for s in where if s not in set(sess)]
    if missing:
        sys.exit("[!] sessions in the split but not in the dataset: %s" % missing)

    # ---- IMP-13: bounds from the training sessions only
    trm = (part == "train")
    lo_t, hi_t = raw[trm].min(axis=0), raw[trm].max(axis=0)
    span = np.where(hi_t > lo_t, hi_t - lo_t, 1.0)
    X = np.clip((raw - lo_t) / span, 0.0, 1.0)
    scaler = {"method": "minmax", "schema_version": "2.0.0",
              "ranges": {k: [float(lo_t[j]), float(hi_t[j])] for j, k in enumerate(FEATURE_ORDER_V2)},
              "fitted_on_sessions": parts["train"], "note": "IMP-13: training sessions only"}

    def idx(p):
        return np.where(sup & (part == p))[0]
    tr, va, te = idx("train"), idx("val"), idx("test")
    for n, ii in (("train", tr), ("val", va), ("test", te)):
        print("[data] %-5s %5d windows  %s" % (n, len(ii), dict(Counter(cls[ii]))))

    # ---- deployable model, fitted on train
    # MOD-01: deployable candidates = HybridModel with / without scan augmentation; threshold grid; pick by val MCC
    grid = sorted(set(np.round(np.linspace(0.05, 0.95, 19), 2)) | {0.35})
    cands = []
    for aug in (True, False):
        m = HybridModel(feature_order=FEATURE_ORDER_V2).fit(X[tr], y[tr], cls[tr], augment=aug)
        sv = np.array([m.core.assess(x, explain=False)["threat_probability"] for x in X[va]])
        t = max(grid, key=lambda t: (metrics(y[va], sv >= t)["mcc"], -abs(t - 0.5)))
        mc = metrics(y[va], sv >= t)["mcc"]
        rv = np.array([m.assess(x, explain=False)["risk_score"] for x in X[va]])
        bv = cls[va] == "benign"
        act_h = float((rv[bv] >= 30).sum()) / (bv.sum() * WIN_S / 3600.0)      # benign windows that trigger an action
        print("[val] HybridModel augment=%s: t=0.35 MCC %.3f | best t=%.2f MCC %.3f | benign actions %.1f/h" % (
            aug, metrics(y[va], sv >= 0.35)["mcc"], t, mc, act_h))
        cands.append((mc, aug, t, m, act_h))
    # rule (validation only): among candidates within 0.02 MCC of the best, fewest benign windows that would
    # trigger a response (risk >= 30) per hour - the deployed system acts on risk, not on the label
    best = max(c[0] for c in cands)
    _, AUG, sel, hm, _ = min((c for c in cands if c[0] >= best - 0.02), key=lambda c: c[4])
    print("[select] augment=%s threshold=%.2f" % (AUG, sel))
    score = lambda ii: np.array([hm.core.assess(x, explain=False)["threat_probability"] for x in X[ii]])

    # ---- comparison detectors on val (fixed thresholds), for the paper table
    compare = {}
    if not a.no_compare:
        import core as C
        for name, det in C.DETECTORS.items():
            try:
                f = det.fit(X[tr], y[tr], cls[tr], FEATURE_ORDER_V2)
                sv, st = f(X[va]), f(X[te])
                compare[name] = {"val": metrics(y[va], sv >= det.thr), "test": metrics(y[te], st >= det.thr)}
                print("[cmp] %-32s val MCC %.3f  test MCC %.3f" % (name, compare[name]["val"]["mcc"], compare[name]["test"]["mcc"]))
            except Exception as e:  # noqa: BLE001
                compare[name] = {"error": str(e)}

    # ---- test, once
    s_te = score(te)
    res = {"pooled": metrics(y[te], s_te >= sel), "per_session": {}}
    for s in parts["test"]:
        m = sess[te] == s
        res["per_session"][s] = metrics(y[te][m], s_te[m] >= sel)
    f1s = [v["f1"] for v in res["per_session"].values()]
    res["mean_f1_over_sessions"] = round(float(np.mean(f1s)), 4)
    per_class = {}
    for c in sorted(set(cls[te]) - {"benign"}):
        m = cls[te] == c
        per_class[c] = {"windows": int(m.sum()), "recall": round(float((s_te[m] >= sel).mean()), 4)}
    res["recall_by_attack_class"] = per_class
    risk_te = np.array([hm.assess(x, explain=False)["risk_score"] for x in X[te]], float)
    bands = {}
    for c in ["benign"] + sorted(set(cls[te]) - {"benign"}):
        m = cls[te] == c
        bands[c] = {"n": int(m.sum()), "ge30": round(float((risk_te[m] >= 30).mean()), 4),
                    "gt50": round(float((risk_te[m] > 50).mean()), 4), "gt70": round(float((risk_te[m] > 70).mean()), 4)}
    res["policy_bands"] = bands
    nb = int((cls[te] == "benign").sum())
    res["benign_rate_limit_per_hour"] = round(float((risk_te[cls[te] == "benign"] >= 30).sum()) / (nb * WIN_S / 3600.0), 1)
    res["benign_heal_per_hour"] = round(float((risk_te[cls[te] == "benign"] > 70).sum()) / (nb * WIN_S / 3600.0), 2)
    print("[test] pooled", res["pooled"]); print("[test] per class recall", per_class); print("[test] policy bands", bands)

    # ---- post-heal benign risk (train + val sessions): 'healing' windows + benign in the 5 min after them
    hv = np.where(np.isin(part, ["train", "val"]))[0]
    post = []
    by_s = defaultdict(list)
    for i in hv:
        by_s[sess[i]].append(i)
    for s, ii in by_s.items():
        heal_end = None
        for i in ii:
            if lab[i] == "healing":
                post.append(("healing", i)); heal_end = t0[i] + WIN_S
            elif lab[i] == "benign" and heal_end is not None and t0[i] - heal_end <= 300:
                post.append(("benign_after_heal", i))
            elif lab[i] == "malware":
                heal_end = None
    # post-grace: the heal episode is labelled for the restore + 150 s pad (collect_session.sh HEAL_PAD); the
    # engine ignores the first 90 s after the restore (grace), so the last (150-90)/5 = 12 healing windows of
    # each heal are what the verification/reinfection rule actually sees on a clean twin.
    runs, cur = [], []
    for k, i in post:
        if k == "healing" and cur and t0[i] - t0[cur[-1]] > 2 * WIN_S:
            runs.append(cur); cur = []
        if k == "healing":
            cur.append(i)
    if cur:
        runs.append(cur)
    post += [("post_grace", i) for r in runs for i in r[-12:]]
    ph = {}
    for kind in ("healing", "post_grace", "benign_after_heal"):
        ii = [i for k, i in post if k == kind]
        if not ii:
            continue
        risk = np.array([hm.assess(X[i], explain=False)["risk_score"] for i in ii], float)
        ph[kind] = {"windows": len(ii), "max": float(risk.max()), "p99": float(np.percentile(risk, 99)),
                    "p95": float(np.percentile(risk, 95)), "median": float(np.median(risk)),
                    "share_ge_50": round(float((risk >= 50).mean()), 4), "share_ge_80": round(float((risk >= 80).mean()), 4)}
    print("[post-heal]", ph)

    # ---- freeze
    hm.core.cfg["t_malicious"] = float(sel)
    hm.save(a.out)
    json.dump(scaler, open(os.path.join(a.out, "scaler.json"), "w"), indent=1)
    card = {"frozen_at_utc": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "dataset": os.path.basename(a.dataset), "split": parts, "substitutions": subs.get("substitutions", {}),
            "labels_used": "benign, malware (IMP-12)", "scaler": "train sessions only (IMP-13)",
            "threshold_t_malicious": float(sel), "scan_augmentation": bool(AUG),
            "candidates_val": {("aug" if c[1] else "no_aug"): {"t": float(c[2]), "val_mcc": c[0], "val_benign_actions_per_h": round(c[4], 1)} for c in cands},
            "selection_rule": "val only: within 0.02 of best val MCC, fewest benign risk>=30 windows per hour", "threshold_chosen_on": "val sessions, best MCC for the chosen candidate",
            "train_windows": int(len(tr)), "val_windows": int(len(va)), "test_windows": int(len(te)),
            "test": res, "post_heal_risk": ph, "comparison": compare,
            "note": "the frozen model is exactly the evaluated one (fitted on training sessions only)"}
    json.dump(card, open(os.path.join(a.out, "model_card.json"), "w"), indent=2)
    json.dump(card, open(os.path.join(a.report, "mod01.json"), "w"), indent=2)

    with open(os.path.join(a.report, "RESULTS.md"), "w") as f:
        f.write("# MOD-01 — final model by session (%s)\n\n" % card["frozen_at_utc"])
        f.write("Dataset `%s`; train %s; val %s; test %s. Substitutions: %s.\n" % (
            card["dataset"], ", ".join(parts["train"]), ", ".join(parts["val"]), ", ".join(parts["test"]),
            subs.get("substitutions", {}) or "none"))
        f.write("Labels benign/malware only (IMP-12); scaler fitted on train sessions (IMP-13); threshold %.2f "
                "chosen on val (best MCC). Test scored once.\n\n" % sel)
        f.write("## Test sessions (deployed HybridModel)\n\n| session | precision | recall | F1 | FPR | MCC | false alarms/h |\n|---|---|---|---|---|---|---|\n")
        for s, m in list(res["per_session"].items()) + [("pooled", res["pooled"])]:
            f.write("| %s | %.3f | %.3f | %.3f | %.3f | %.3f | %.1f |\n" % (s, m["precision"], m["recall"], m["f1"], m["fpr"], m["mcc"], m["false_alarms_per_hour"]))
        f.write("\nMean F1 over test sessions: %.3f\n\n## Recall by attack class (test)\n\n" % res["mean_f1_over_sessions"])
        for c, v in per_class.items():
            f.write("- %s: %.3f (%d windows)\n" % (c, v["recall"], v["windows"]))
        f.write("\n## Policy bands on test windows (risk score)\n\n| class | n | r>=30 (act) | r>50 (strict) | r>70 (heal) |\n|---|---|---|---|---|\n")
        for c, v in res["policy_bands"].items():
            f.write("| %s | %d | %.1f%% | %.1f%% | %.1f%% |\n" % (c, v["n"], 100 * v["ge30"], 100 * v["gt50"], 100 * v["gt70"]))
        f.write("\nBenign windows reaching r>=30: %.1f per hour; r>70: %.2f per hour.\n" % (res["benign_rate_limit_per_hour"], res["benign_heal_per_hour"]))
        if compare:
            f.write("\n## Comparison detectors (fixed thresholds, same split)\n\n| detector | val MCC | test MCC | test F1 | test FPR |\n|---|---|---|---|---|\n")
            for n, v in compare.items():
                if "error" in v:
                    f.write("| %s | error: %s | | | |\n" % (n, v["error"][:60])); continue
                f.write("| %s | %.3f | %.3f | %.3f | %.3f |\n" % (n, v["val"]["mcc"], v["test"]["mcc"], v["test"]["f1"], v["test"]["fpr"]))
        f.write("\n## Post-heal benign risk (train + val sessions)\n\n")
        for k, v in ph.items():
            f.write("- %s: %d windows, median %.0f, p95 %.0f, p99 %.0f, max %.0f; >=50: %.1f%%, >=80: %.1f%%\n" % (
                k, v["windows"], v["median"], v["p95"], v["p99"], v["max"], 100 * v["share_ge_50"], 100 * v["share_ge_80"]))
    print("[+] frozen model -> %s ; report -> %s" % (a.out, a.report))


if __name__ == "__main__":
    main()
