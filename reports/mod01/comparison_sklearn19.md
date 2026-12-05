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

