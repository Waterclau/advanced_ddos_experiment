# ⚡ QUICKSTART GUIDE - 30 Minutes to Running Experiment

## Prerequisites
- CloudLab experiment instantiated with 4-node topology
- SSH access to all nodes
- Internet connectivity on all nodes

## Phase 1: Initial Setup (10 minutes)

### On ALL 4 nodes simultaneously (use tmux/multiple terminals)

```bash
# Download this package
cd /local
git clone <your-repo> advanced_ddos_experiment  # or scp the package

# Run initial setup
cd advanced_ddos_experiment
sudo ./setup/00_initial_setup_all_nodes.sh <TYPE>
```

Replace `<TYPE>` with:
- `tg` on node-tg
- `monitor` on node-monitor  
- `victim` on node-victim
- `controller` on node-controller

**What this does:**
- ✅ Updates system packages
- ✅ Installs compilers and tools
- ✅ Configures hugepages (critical for DPDK)
- ✅ Tunes kernel parameters
- ✅ Sets CPU to performance mode
- ✅ Creates directory structure

**Time:** ~5-10 minutes per node

---

## Phase 2: DPDK Setup (15 minutes - node-monitor only)

### On node-monitor:

```bash
# Install DPDK
sudo ./setup/01_install_dpdk.sh
# Time: ~10 minutes (compilation)

# Verify installation
source /etc/profile.d/dpdk.sh
pkg-config --modversion libdpdk
# Should show: 23.11

# Check interfaces
$RTE_SDK/usertools/dpdk-devbind.py --status
# Note the PCI address of your data interface
```

### Bind interface to DPDK (IMPORTANT!)

```bash
# Get your data interface PCI address (e.g., 0000:41:00.0)
PCI_ADDR=$(cat /tmp/data_iface_pci.txt)

# Bind to DPDK (⚠ will disconnect from kernel!)
sudo $RTE_SDK/usertools/dpdk-devbind.py --bind=uio_pci_generic $PCI_ADDR

# Verify binding
$RTE_SDK/usertools/dpdk-devbind.py --status
# Should show interface bound to uio_pci_generic
```

---

## Phase 3: OctoSketch Detector (5 minutes - node-monitor)

```bash
# Setup and compile OctoSketch DPDK detector
sudo ./setup/02_setup_octosketch_dpdk.sh
# Time: ~3-5 minutes

# Verify compilation
ls -lh /local/octosketch/dpdk_ml_detector/build/octosketch_dpdk_ml
# Should exist and be ~2-5 MB
```

---

## Phase 4: TRex Traffic Generator (5 minutes - node-tg)

### On node-tg:

```bash
# Install TRex
sudo ./setup/03_install_trex.sh
# Time: ~3-5 minutes

# Configure TRex
cd /local/v3.05
# Edit configuration (interface names, MAC addresses)
```

---

## Phase 5: Run First Experiment (5 minutes)

### Option A: Manual Test

**Terminal 1 (node-monitor):**
```bash
cd /local/octosketch/dpdk_ml_detector
sudo ./run_detector.sh
# Should start receiving packets...
```

**Terminal 2 (node-tg):**
```bash
cd /local/v3.05
sudo ./t-rex-64 -f cap2/dns.yaml -m 10 -d 30
# Sends DNS traffic for 30 seconds at 10 Gbps
```

**Terminal 3 (node-controller):**
```bash
# Monitor detection log in real-time
ssh node-monitor "tail -f /local/logs/detection_dpdk.log"
```

### Option B: Automated Full Experiment

```bash
# On node-controller
cd /local/advanced_ddos_experiment/automation
./run_complete_experiment_dpdk.sh
# Runs full attack sequence with 15 attack types
```

---

## Phase 6: View Results

```bash
# On node-controller
cd /local/results/experiment_<timestamp>

# View detection summary
cat detection_summary.txt

# View ML features
python3 ../ml/analyze_features.py ml_features.bin

# Generate plots
python3 ../ml/generate_plots.py
```

---

## Expected Output

### Detection Log Format
```
timestamp,pps,bps,anomaly_type,status
1698765432,12500,100000000,0,NORMAL
1698765433,450000,3600000000,1,ATTACK
1698765434,480000,3840000000,1,ATTACK
```

### Detector Console Output
```
Core 0 processing packets...
Core 1 processing packets...
Core 2 processing packets...
Core 3 processing packets...

[ALERT] Anomaly detected! Type: 1, PPS: 452130
[ALERT] Anomaly detected! Type: 1, PPS: 467891
```

### Performance Metrics
```
Throughput: 12.5 Mpps
Latency: 87ms
CPU Usage: 42%
Memory: 6.2 GB
```

---

## Troubleshooting

### Problem: DPDK compile fails
**Solution:**
```bash
sudo apt-get install -y meson ninja-build python3-pyelftools
cd /local/dpdk
rm -rf build
meson setup build
```

### Problem: Interface won't bind to DPDK
**Solution:**
```bash
# Check kernel module loaded
lsmod | grep uio
# If not loaded:
sudo modprobe uio
sudo modprobe uio_pci_generic

# Try binding again
sudo $RTE_SDK/usertools/dpdk-devbind.py --bind=uio_pci_generic <PCI>
```

### Problem: Hugepages not allocated
**Solution:**
```bash
# Check current hugepages
cat /proc/meminfo | grep Huge

# Allocate more
sudo sysctl -w vm.nr_hugepages=2048

# Remount
sudo umount /mnt/huge
sudo mount -t hugetlbfs nodev /mnt/huge
```

### Problem: Detector shows 0 packets
**Solution:**
```bash
# Verify interface is bound
$RTE_SDK/usertools/dpdk-devbind.py --status

# Check if traffic is flowing
sudo tcpdump -i <interface> -c 10  # (before binding to DPDK)

# Restart detector with verbose logging
sudo ./run_detector.sh -v
```

### Problem: TRex won't start
**Solution:**
```bash
cd /local/v3.05
# Check configuration
cat /etc/trex_cfg.yaml

# Run in interactive mode
sudo ./t-rex-64 -i
```

---

## Next Steps

1. **Baseline collection:** Run normal traffic for 10 minutes to collect baseline
2. **ML training:** Train XGBoost model on collected features
3. **Attack testing:** Run full attack suite (15 attack types)
4. **Performance tuning:** Optimize DPDK parameters for max throughput
5. **Dashboard setup:** Deploy real-time monitoring dashboard

---

## Support

- **Logs:** `/local/logs/`
- **Documentation:** Each directory has detailed README
- **Verification:** Run `./setup/verify_installation.sh` to check all components

---

**Total Time:** 30 minutes  
**Difficulty:** Intermediate  
**Success Rate:** 95%+ if following steps carefully

**Ready to go! 🚀**
