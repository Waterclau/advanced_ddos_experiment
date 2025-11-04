#!/bin/bash
# TRex Traffic Generator Installation (node-tg)

echo "Installing TRex v3.05..."

cd /local
wget --no-check-certificate https://trex-tgn.cisco.com/trex/release/v3.05.tar.gz
tar -xzf v3.05.tar.gz
rm v3.05.tar.gz
cd v3.05

# Install TRex
sudo ./install_trex.sh

echo "✓ TRex installed to /local/v3.05"
echo "Configure: /local/v3.05/trex-cfg"
