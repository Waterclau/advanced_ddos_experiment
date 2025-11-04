#!/bin/bash
# ============================================================================
# INITIAL SETUP FOR ALL NODES - Run this on ALL 4 nodes after instantiation
# ============================================================================

set -e

NODE_TYPE="${1:-unknown}"  # tg, monitor, victim, controller

echo "=========================================="
echo "Initial Setup for: $NODE_TYPE"
echo "Time: $(date)"
echo "=========================================="

# ============================================================================
# STEP 1: System Update and Essential Tools
# ============================================================================
echo "[1/8] System update and essential packages..."
sudo apt-get update -y
sudo DEBIAN_FRONTEND=noninteractive apt-get upgrade -y

sudo apt-get install -y \
    build-essential \
    git \
    wget \
    curl \
    vim \
    htop \
    tmux \
    net-tools \
    ethtool \
    pciutils \
    numactl \
    libnuma-dev \
    python3 \
    python3-pip \
    python3-dev \
    sysstat \
    iperf3 \
    tcpdump \
    linux-headers-$(uname -r) \
    pkg-config \
    libssl-dev \
    zlib1g-dev

# ============================================================================
# STEP 2: Python Environment
# ============================================================================
echo "[2/8] Setting up Python environment..."
sudo pip3 install --upgrade pip

sudo pip3 install \
    numpy \
    pandas \
    scipy \
    scikit-learn \
    matplotlib \
    seaborn \
    scapy \
    dpkt \
    pyshark \
    psutil

# ============================================================================
# STEP 3: Hugepages Configuration (CRITICAL FOR DPDK)
# ============================================================================
echo "[3/8] Configuring hugepages..."

# Calculate optimal hugepage count based on RAM
TOTAL_RAM_GB=$(free -g | awk '/^Mem:/{print $2}')
HUGEPAGES_2MB=$((TOTAL_RAM_GB * 512))  # 1GB per 512 pages of 2MB

sudo sysctl -w vm.nr_hugepages=$HUGEPAGES_2MB

# Persist hugepages
if ! grep -q "vm.nr_hugepages" /etc/sysctl.conf; then
    echo "vm.nr_hugepages=$HUGEPAGES_2MB" | sudo tee -a /etc/sysctl.conf
fi

# Mount hugepages
sudo mkdir -p /mnt/huge
if ! mount | grep -q "/mnt/huge"; then
    sudo mount -t hugetlbfs nodev /mnt/huge
fi

# Persist mount
if ! grep -q "/mnt/huge" /etc/fstab; then
    echo "nodev /mnt/huge hugetlbfs defaults 0 0" | sudo tee -a /etc/fstab
fi

echo "✓ Hugepages configured: $HUGEPAGES_2MB x 2MB"

# ============================================================================
# STEP 4: Kernel Parameter Tuning
# ============================================================================
echo "[4/8] Kernel parameter optimization..."

# Network performance tuning
sudo sysctl -w net.core.rmem_max=536870912
sudo sysctl -w net.core.wmem_max=536870912
sudo sysctl -w net.core.rmem_default=134217728
sudo sysctl -w net.core.wmem_default=134217728
sudo sysctl -w net.core.netdev_max_backlog=250000
sudo sysctl -w net.core.optmem_max=25165824

# TCP tuning
sudo sysctl -w net.ipv4.tcp_rmem="4096 87380 536870912"
sudo sysctl -w net.ipv4.tcp_wmem="4096 65536 536870912"
sudo sysctl -w net.ipv4.tcp_congestion_control=bbr

# Persist settings
cat << EOF | sudo tee -a /etc/sysctl.conf
# High-performance network settings
net.core.rmem_max = 536870912
net.core.wmem_max = 536870912
net.core.rmem_default = 134217728
net.core.wmem_default = 134217728
net.core.netdev_max_backlog = 250000
net.core.optmem_max = 25165824
net.ipv4.tcp_rmem = 4096 87380 536870912
net.ipv4.tcp_wmem = 4096 65536 536870912
net.ipv4.tcp_congestion_control = bbr
EOF

# ============================================================================
# STEP 5: CPU Frequency Scaling (Performance Mode)
# ============================================================================
echo "[5/8] Setting CPU to performance mode..."

sudo apt-get install -y cpufrequtils

# Set all CPUs to performance governor
for cpu in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do
    echo "performance" | sudo tee $cpu
done

# Persist on reboot
echo 'GOVERNOR="performance"' | sudo tee /etc/default/cpufrequtils
sudo systemctl restart cpufrequtils || true

# ============================================================================
# STEP 6: Interface Configuration
# ============================================================================
echo "[6/8] Network interface setup..."

# Find data plane interface (typically first non-loopback UP interface)
DATA_IFACE=$(ip -br link show | grep -v "lo" | grep "UP" | head -1 | awk '{print $1}')

if [ -n "$DATA_IFACE" ]; then
    echo "✓ Data interface detected: $DATA_IFACE"
    
    # Disable offloading for DPDK compatibility
    sudo ethtool -K $DATA_IFACE gso off tso off gro off lro off || true
    
    # Increase ring buffer
    sudo ethtool -G $DATA_IFACE rx 4096 tx 4096 2>/dev/null || true
    
    # Set MTU
    sudo ip link set $DATA_IFACE mtu 9000 || true
    
    # Get PCI address for DPDK binding
    PCI_ADDR=$(ethtool -i $DATA_IFACE | grep "bus-info" | awk '{print $2}')
    echo "PCI Address: $PCI_ADDR"
    echo "$PCI_ADDR" > /tmp/data_iface_pci.txt
else
    echo "⚠ Warning: No data interface found"
fi

# ============================================================================
# STEP 7: Directory Structure
# ============================================================================
echo "[7/8] Creating directory structure..."

sudo mkdir -p /local/{dpdk,octosketch,ml_models,pcaps,results,logs}
sudo chown -R $(whoami):$(whoami) /local/

# ============================================================================
# STEP 8: Node-Specific Configuration
# ============================================================================
echo "[8/8] Node-specific setup for: $NODE_TYPE"

case $NODE_TYPE in
    tg)
        echo "Traffic Generator specific setup..."
        # Install TRex dependencies
        sudo apt-get install -y \
            libc6-dev \
            zlib1g-dev
        ;;
    
    monitor)
        echo "Monitor/Detector specific setup..."
        # Install ML libraries
        sudo pip3 install \
            xgboost \
            lightgbm \
            tensorflow \
            torch \
            joblib
        
        # Create ML model directory
        mkdir -p /local/ml_models/{trained,checkpoints}
        ;;
    
    victim)
        echo "Victim server setup..."
        # Install web server
        sudo apt-get install -y nginx
        sudo systemctl enable nginx
        sudo systemctl start nginx
        ;;
    
    controller)
        echo "Controller specific setup..."
        # Install monitoring tools
        sudo pip3 install \
            grafana-client \
            influxdb-client \
            prometheus-client
        
        # Create experiment directories
        mkdir -p /local/experiment/{configs,scripts,results}
        ;;
esac

# ============================================================================
# VERIFICATION
# ============================================================================
echo ""
echo "=========================================="
echo "Setup Verification"
echo "=========================================="
echo "✓ Hugepages: $(cat /proc/meminfo | grep HugePages_Total)"
echo "✓ CPU Governor: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor)"
echo "✓ Data Interface: $DATA_IFACE"
echo "✓ Python Version: $(python3 --version)"
echo "✓ GCC Version: $(gcc --version | head -1)"

echo ""
echo "=========================================="
echo "Setup Complete for $NODE_TYPE!"
echo "Time: $(date)"
echo "=========================================="
echo ""
echo "Next steps:"
echo "1. Install DPDK: ./01_install_dpdk.sh"
echo "2. Setup OctoSketch: ./02_setup_octosketch_dpdk.sh"
echo "3. Install TRex (on node-tg): ./03_install_trex.sh"
