#!/bin/bash
# ============================================================================
# DPDK INSTALLATION - Run on node-monitor (and optionally node-tg if using DPDK TRex)
# ============================================================================

set -e

DPDK_VERSION="23.11"
DPDK_DIR="/local/dpdk"
INSTALL_DIR="/usr/local"

echo "=========================================="
echo "Installing DPDK $DPDK_VERSION"
echo "=========================================="

cd /local

# ============================================================================
# STEP 1: Download DPDK
# ============================================================================
if [ ! -d "$DPDK_DIR" ]; then
    echo "[1/6] Downloading DPDK $DPDK_VERSION..."
    wget -q https://fast.dpdk.org/rel/dpdk-${DPDK_VERSION}.tar.xz
    tar xf dpdk-${DPDK_VERSION}.tar.xz
    mv dpdk-stable-${DPDK_VERSION} dpdk
    rm dpdk-${DPDK_VERSION}.tar.xz
else
    echo "[1/6] DPDK directory already exists"
fi

cd $DPDK_DIR

# ============================================================================
# STEP 2: Install Dependencies
# ============================================================================
echo "[2/6] Installing build dependencies..."
sudo apt-get install -y \
    meson \
    ninja-build \
    python3-pyelftools \
    libnuma-dev \
    libpcap-dev

# ============================================================================
# STEP 3: Configure DPDK Build
# ============================================================================
echo "[3/6] Configuring DPDK build..."

# Meson build configuration
meson setup build \
    -Dexamples=l2fwd,l3fwd \
    -Dtests=false \
    -Denable_kmods=false \
    -Dprefix=$INSTALL_DIR

# ============================================================================
# STEP 4: Compile DPDK
# ============================================================================
echo "[4/6] Compiling DPDK (this may take 10-15 minutes)..."
cd build
ninja -j $(nproc)

# ============================================================================
# STEP 5: Install DPDK
# ============================================================================
echo "[5/6] Installing DPDK..."
sudo ninja install
sudo ldconfig

# ============================================================================
# STEP 6: Setup Environment Variables
# ============================================================================
echo "[6/6] Setting up environment..."

# Add DPDK to environment
cat << EOF | sudo tee /etc/profile.d/dpdk.sh
export RTE_SDK=$DPDK_DIR
export RTE_TARGET=build
export PKG_CONFIG_PATH=$INSTALL_DIR/lib/x86_64-linux-gnu/pkgconfig:\$PKG_CONFIG_PATH
export LD_LIBRARY_PATH=$INSTALL_DIR/lib/x86_64-linux-gnu:\$LD_LIBRARY_PATH
EOF

source /etc/profile.d/dpdk.sh

# ============================================================================
# STEP 7: Bind Network Interface to DPDK
# ============================================================================
echo ""
echo "=========================================="
echo "Network Interface Binding"
echo "=========================================="

# Load kernel modules
sudo modprobe uio
sudo modprobe uio_pci_generic

# Get interface PCI address
if [ -f /tmp/data_iface_pci.txt ]; then
    PCI_ADDR=$(cat /tmp/data_iface_pci.txt)
    echo "PCI Address: $PCI_ADDR"
    
    # Show current binding
    echo ""
    echo "Current interface status:"
    $DPDK_DIR/usertools/dpdk-devbind.py --status
    
    echo ""
    echo "=========================================="
    echo "IMPORTANT: Interface Binding"
    echo "=========================================="
    echo "To bind interface to DPDK (will disconnect from kernel):"
    echo ""
    echo "  sudo $DPDK_DIR/usertools/dpdk-devbind.py --bind=uio_pci_generic $PCI_ADDR"
    echo ""
    echo "To unbind (restore to kernel):"
    echo "  sudo $DPDK_DIR/usertools/dpdk-devbind.py --bind=mlx5_core $PCI_ADDR"
    echo ""
    echo "⚠ WARNING: Binding will disconnect SSH if using data interface!"
    echo "⚠ Use management interface for SSH or run in tmux/screen"
else
    echo "⚠ No PCI address found. Run 00_initial_setup_all_nodes.sh first"
fi

# ============================================================================
# VERIFICATION
# ============================================================================
echo ""
echo "=========================================="
echo "DPDK Installation Verification"
echo "=========================================="

# Check DPDK version
if command -v pkg-config &> /dev/null; then
    DPDK_VER=$(pkg-config --modversion libdpdk 2>/dev/null || echo "Not found")
    echo "✓ DPDK Version: $DPDK_VER"
else
    echo "✓ DPDK installed (pkg-config not available)"
fi

# Check hugepages
echo "✓ Hugepages: $(cat /proc/meminfo | grep HugePages_Total)"

# Check examples compiled
if [ -f "$DPDK_DIR/build/examples/dpdk-l2fwd" ]; then
    echo "✓ L2FWD example compiled"
fi

# Check available DPDK devices
echo ""
echo "Available DPDK-compatible devices:"
$DPDK_DIR/usertools/dpdk-devbind.py --status-dev net

echo ""
echo "=========================================="
echo "DPDK Installation Complete!"
echo "=========================================="
echo ""
echo "Environment variables set in: /etc/profile.d/dpdk.sh"
echo "Source it: source /etc/profile.d/dpdk.sh"
echo ""
echo "Next: ./02_setup_octosketch_dpdk.sh"
