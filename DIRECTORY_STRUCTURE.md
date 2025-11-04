# Directory Structure

```
advanced_ddos_experiment/
├── README.md                  Main documentation
├── QUICKSTART.md              30-minute setup guide
├── DIRECTORY_STRUCTURE.md     This file
│
├── setup/                     Installation scripts (run in order)
│   ├── 00_initial_setup_all_nodes.sh    (All nodes)
│   ├── 01_install_dpdk.sh               (node-monitor)
│   ├── 02_setup_octosketch_dpdk.sh      (node-monitor)
│   └── 03_install_trex.sh               (node-tg)
│
├── detector/                  DPDK detector implementation
│   ├── README.md
│   └── (detector code in /local/octosketch after setup)
│
├── ml/                        Machine learning components
│   ├── README.md
│   ├── train_xgboost_model.py           Train classifier
│   ├── train_lstm_model.py              Deep learning (optional)
│   └── analyze_features.py              Feature analysis
│
├── attacks/                   TRex attack generation
│   ├── README.md
│   ├── attack_profiles/                 15 attack YAML files
│   └── generate_attacks.sh              Automation
│
├── monitoring/                Real-time monitoring
│   ├── README.md
│   ├── setup_grafana.sh                 Dashboard setup
│   └── dashboards/                      Grafana JSON
│
└── automation/                End-to-end automation
    ├── README.md
    ├── run_complete_experiment_dpdk.sh  Full experiment
    ├── collect_results.sh               Result aggregation
    └── generate_report.py               PDF report generation
```

## File Locations After Installation

```
/local/
├── dpdk/                      DPDK installation
├── octosketch/                OctoSketch detector
│   └── dpdk_ml_detector/      Main detector binary
├── v3.05/                     TRex traffic generator
├── ml_models/                 Trained ML models
├── pcaps/                     Traffic captures
├── logs/                      Detection logs
│   ├── detection_dpdk.log     Main detection log
│   └── ml_features.bin        Binary feature data
└── results/                   Experiment results
    └── experiment_YYYYMMDD_HHMMSS/
```
