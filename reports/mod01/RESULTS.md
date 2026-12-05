# MOD-01 — final model by session (2026-12-04T11:37:44Z)

Dataset `dataset_v4_sessions.jsonl`; train L20261016, L20261019, S01, S03, S05, S06, S08, S10, S11, S13, S15, S17; val S04, S09, S18; test S07, S12, S16. Substitutions: {'S02': 'S17', 'S14': 'S18'}.
Labels benign/malware only (IMP-12); scaler fitted on train sessions (IMP-13); threshold 0.15 chosen on val (best MCC). Test scored once.

## Test sessions (deployed HybridModel)

| session | precision | recall | F1 | FPR | MCC | false alarms/h |
|---|---|---|---|---|---|---|
| S07 | 0.594 | 0.594 | 0.594 | 0.184 | 0.410 | 132.9 |
| S12 | 0.664 | 0.821 | 0.734 | 0.187 | 0.603 | 134.8 |
| S16 | 0.565 | 0.718 | 0.632 | 0.247 | 0.446 | 177.7 |
| pooled | 0.609 | 0.711 | 0.656 | 0.206 | 0.486 | 148.3 |

Mean F1 over test sessions: 0.654

## Recall by attack class (test)

- beacon: 0.588 (221 windows)
- bruteforce: 1.000 (32 windows)
- dos: 1.000 (13 windows)
- scan: 1.000 (49 windows)

## Policy bands on test windows (risk score)

| class | n | r>=30 (act) | r>50 (strict) | r>70 (heal) |
|---|---|---|---|---|
| benign | 699 | 3.3% | 0.1% | 0.0% |
| beacon | 221 | 10.9% | 0.4% | 0.0% |
| bruteforce | 32 | 100.0% | 100.0% | 100.0% |
| dos | 13 | 100.0% | 100.0% | 100.0% |
| scan | 49 | 77.5% | 67.3% | 55.1% |

Benign windows reaching r>=30: 23.7 per hour; r>70: 0.00 per hour.

## Post-heal benign risk (train + val sessions)

- healing: 703 windows, median 30, p95 81, p99 81, max 86; >=50: 27.3%, >=80: 8.7%
- post_grace: 192 windows, median 20, p95 39, p99 43, max 44; >=50: 0.0%, >=80: 0.0%
