#!/bin/bash
# Complete DPDK Experiment Automation

TIMESTAMP=$(date +%Y%m%d_%H%M%S)
RESULTS_DIR="/local/results/experiment_${TIMESTAMP}"

mkdir -p ${RESULTS_DIR}/logs

echo "=========================================="
echo "Advanced DPDK DDoS Detection Experiment"
echo "Timestamp: $TIMESTAMP"
echo "=========================================="

# Phase 1: Start detector on node-monitor
echo "[Phase 1] Starting DPDK detector..."
ssh node-monitor "cd /local/octosketch/dpdk_ml_detector && nohup sudo ./run_detector.sh > ${RESULTS_DIR}/logs/detector.log 2>&1 &"
sleep 10

# Phase 2: Baseline traffic (2 minutes)
echo "[Phase 2] Generating baseline traffic (2 min)..."
ssh node-tg "cd /local/v3.05 && sudo ./t-rex-64 -f cap2/dns.yaml -m 1 -d 120 > ${RESULTS_DIR}/logs/trex_baseline.log 2>&1"

# Phase 3: Attack sequence (15 attack types)
echo "[Phase 3] Running attack sequence..."
# ... attack sequence implementation ...

# Phase 4: Collect results
echo "[Phase 4] Collecting results..."
scp node-monitor:/local/logs/detection_dpdk.log ${RESULTS_DIR}/
scp node-monitor:/local/logs/ml_features.bin ${RESULTS_DIR}/

echo "=========================================="
echo "Experiment Complete!"
echo "Results: ${RESULTS_DIR}"
echo "=========================================="
