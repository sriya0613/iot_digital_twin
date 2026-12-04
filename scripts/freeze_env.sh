#!/bin/bash
# scripts/freeze_env.sh — write requirements.lock with the exact package versions on this machine (IMP-16),
# plus the system tools the twin needs. Run once on the twin VM:  bash scripts/freeze_env.sh
cd "$(dirname "$0")/.."
{
  echo "# generated $(date -u +%FT%TZ) on $(hostname) by scripts/freeze_env.sh"
  echo "# python $(python3 -V 2>&1 | cut -d' ' -f2)"
  python3 -m pip freeze 2>/dev/null | grep -iE '^(numpy|scipy|scikit-learn|joblib|xgboost|shap|matplotlib|scapy|ryu|eventlet|streamlit|pytest|river)=='
  echo "# system: $(ovs-vsctl --version 2>/dev/null | head -1) | $(qemu-system-arm --version 2>/dev/null | head -1) | $(uname -sr)"
} > requirements.lock
cat requirements.lock
