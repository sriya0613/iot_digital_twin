# MOD-01 — final model by session (2026-12-04T11:03:03Z)

Dataset `dataset_v4_sessions.jsonl`; train L20261016, L20261019, S01, S03, S05, S06, S08, S10, S11, S13, S15, S17; val S04, S09, S18; test S07, S12, S16. Substitutions: {'S02': 'S17', 'S14': 'S18'}.
Labels benign/malware only (IMP-12); scaler fitted on train sessions (IMP-13); threshold 0.15 chosen on val (best MCC). Test scored once.

## Test sessions (deployed HybridModel)

| session | precision | recall | F1 | FPR | MCC | false alarms/h |
|---|---|---|---|---|---|---|
| S07 | 0.608 | 0.613 | 0.610 | 0.180 | 0.432 | 129.8 |
| S12 | 0.664 | 0.821 | 0.734 | 0.187 | 0.603 | 134.8 |
| S16 | 0.562 | 0.699 | 0.623 | 0.242 | 0.434 | 174.6 |
| pooled | 0.612 | 0.711 | 0.658 | 0.203 | 0.489 | 146.3 |

Mean F1 over test sessions: 0.656

## Recall by attack class (test)

- beacon: 0.588 (221 windows)
- bruteforce: 1.000 (32 windows)
- dos: 1.000 (13 windows)
- scan: 1.000 (49 windows)

## Policy bands on test windows (risk score)

| class | n | r>=30 (act) | r>50 (strict) | r>70 (heal) |
|---|---|---|---|---|
| benign | 699 | 3.4% | 0.1% | 0.1% |
| beacon | 221 | 10.0% | 0.4% | 0.0% |
| bruteforce | 32 | 100.0% | 100.0% | 100.0% |
| dos | 13 | 100.0% | 100.0% | 100.0% |
| scan | 49 | 77.5% | 67.3% | 55.1% |

Benign windows reaching r>=30: 24.7 per hour; r>70: 1.03 per hour.

## Comparison detectors (fixed thresholds, same split)

| detector | val MCC | test MCC | test F1 | test FPR |
|---|---|---|---|---|
| paper: fused XGB+SGD (aug) | 0.447 | 0.415 | 0.452 | 0.024 |
| fused XGB+SGD (no aug) | 0.510 | 0.502 | 0.662 | 0.413 |
| XGBoost only (aug) | 0.459 | 0.424 | 0.416 | 0.007 |
| SGD only (aug) | 0.430 | 0.386 | 0.407 | 0.020 |
| Random forest | 0.474 | 0.491 | 0.657 | 0.190 |
| Random forest (aug) | 0.458 | 0.475 | 0.575 | 0.060 |
| Logistic regression | 0.491 | 0.491 | 0.658 | 0.197 |
| One-rule threshold | 0.395 | 0.400 | 0.611 | 0.408 |
| Autoencoder (benign-only) | 0.384 | 0.377 | 0.355 | 0.007 |
| Isolation forest (benign-only) | 0.321 | 0.306 | 0.278 | 0.010 |

## Post-heal benign risk (train + val sessions)

- healing: 703 windows, median 30, p95 80, p99 81, max 81; >=50: 27.3%, >=80: 8.5%
- post_grace: 192 windows, median 20, p95 38, p99 41, max 42; >=50: 0.0%, >=80: 0.0%
