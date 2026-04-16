#!/bin/bash
# ============================================================
# setup.sh — Wireshark Setup & Launch Script
# Project 01: Network Traffic Capture and Protocol Analysis
# MarkKings Group LLC | By Akam Dasi
#
# PURPOSE: Verify Wireshark is installed on Kali Linux,
#          install it if missing, and launch with correct
#          permissions for lab use.
#
# USAGE:   sudo ./setup.sh
#
# WARNING: This script is intended for lab/VM use only.
#          Do not capture traffic on networks you do not own.
# ============================================================

set -e

# Color codes for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

CAPTURE_DIR="$HOME/captures/http-objects"
LOG_FILE="$HOME/captures/setup.log"

echo -e "${BLUE}============================================${NC}"
echo -e "${BLUE}  MarkKings Group LLC — Project 01 Setup   ${NC}"
echo -e "${BLUE}  Network Traffic Capture Lab               ${NC}"
echo -e "${BLUE}============================================${NC}"
echo ""

# -------------------------------------------------------
# 1. Check for root/sudo
# -------------------------------------------------------
if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}[ERROR] This script must be run as root or with sudo.${NC}"
    echo "       Run: sudo ./setup.sh"
    exit 1
fi

echo -e "${GREEN}[OK] Running with elevated privileges.${NC}"

# -------------------------------------------------------
# 2. Create capture directories
# -------------------------------------------------------
echo -e "${YELLOW}[*] Creating capture directories...${NC}"
mkdir -p "$CAPTURE_DIR"
mkdir -p "$(dirname "$LOG_FILE")"
echo "Setup started: $(date)" > "$LOG_FILE"
echo -e "${GREEN}[OK] Capture directory: $CAPTURE_DIR${NC}"

# -------------------------------------------------------
# 3. Update package list
# -------------------------------------------------------
echo -e "${YELLOW}[*] Updating package list...${NC}"
apt-get update -qq 2>&1 | tee -a "$LOG_FILE"
echo -e "${GREEN}[OK] Package list updated.${NC}"

# -------------------------------------------------------
# 4. Check and install Wireshark
# -------------------------------------------------------
echo -e "${YELLOW}[*] Checking for Wireshark...${NC}"
if command -v wireshark &>/dev/null; then
    WS_VERSION=$(wireshark --version 2>&1 | head -1)
    echo -e "${GREEN}[OK] Wireshark already installed: $WS_VERSION${NC}"
    echo "Wireshark version: $WS_VERSION" >> "$LOG_FILE"
else
    echo -e "${YELLOW}[*] Wireshark not found. Installing...${NC}"
    # Pre-answer debconf question to allow non-root capture
    echo "wireshark-common wireshark-common/install-setuid boolean true" | debconf-set-selections
    DEBIAN_FRONTEND=noninteractive apt-get install -y wireshark tshark 2>&1 | tee -a "$LOG_FILE"
    if command -v wireshark &>/dev/null; then
        echo -e "${GREEN}[OK] Wireshark installed successfully.${NC}"
    else
        echo -e "${RED}[ERROR] Wireshark installation failed. Check $LOG_FILE for details.${NC}"
        exit 1
    fi
fi

# -------------------------------------------------------
# 5. Check and install tshark (CLI)
# -------------------------------------------------------
echo -e "${YELLOW}[*] Checking for tshark...${NC}"
if command -v tshark &>/dev/null; then
    TSHARK_VERSION=$(tshark --version 2>&1 | head -1)
    echo -e "${GREEN}[OK] tshark available: $TSHARK_VERSION${NC}"
else
    echo -e "${YELLOW}[*] Installing tshark...${NC}"
    DEBIAN_FRONTEND=noninteractive apt-get install -y tshark 2>&1 | tee -a "$LOG_FILE"
fi

# -------------------------------------------------------
# 6. Add current user to wireshark group (enables non-root capture)
# -------------------------------------------------------
REAL_USER="${SUDO_USER:-$(logname 2>/dev/null || echo kali)}"
echo -e "${YELLOW}[*] Adding user '$REAL_USER' to wireshark group...${NC}"
usermod -aG wireshark "$REAL_USER" 2>&1 | tee -a "$LOG_FILE"
echo -e "${GREEN}[OK] User '$REAL_USER' added to wireshark group.${NC}"
echo -e "${YELLOW}[!] NOTE: You must log out and back in for group changes to take effect.${NC}"

# -------------------------------------------------------
# 7. Install additional useful tools
# -------------------------------------------------------
echo -e "${YELLOW}[*] Checking for curl and net-tools...${NC}"
DEBIAN_FRONTEND=noninteractive apt-get install -y curl net-tools dnsutils 2>&1 | tee -a "$LOG_FILE"
echo -e "${GREEN}[OK] Supporting tools installed.${NC}"

# -------------------------------------------------------
# 8. Detect available network interfaces
# -------------------------------------------------------
echo ""
echo -e "${BLUE}---- Available Network Interfaces ----${NC}"
INTERFACES=$(ip -o link show | awk -F': ' '{print $2}' | grep -v lo)
for iface in $INTERFACES; do
    IP=$(ip -4 addr show "$iface" 2>/dev/null | grep -oP '(?<=inet\s)\d+(\.\d+){3}' | head -1)
    if [[ -n "$IP" ]]; then
        echo -e "  ${GREEN}$iface${NC} — $IP"
    else
        echo -e "  ${YELLOW}$iface${NC} — (no IP assigned)"
    fi
done

# Determine recommended interface
RECOMMENDED=$(ip route | grep default | awk '{print $5}' | head -1)
if [[ -n "$RECOMMENDED" ]]; then
    echo ""
    echo -e "${GREEN}[*] Recommended capture interface: ${YELLOW}$RECOMMENDED${NC}"
    echo "Recommended interface: $RECOMMENDED" >> "$LOG_FILE"
fi

# -------------------------------------------------------
# 9. Create a quick-start capture script
# -------------------------------------------------------
QUICK_CAPTURE="$HOME/captures/start-capture.sh"
cat > "$QUICK_CAPTURE" <<CAPTURE_SCRIPT
#!/bin/bash
# Quick-start packet capture
# Generated by Project 01 setup.sh — MarkKings Group LLC

INTERFACE="${RECOMMENDED:-eth0}"
OUTPUT_FILE="\$HOME/captures/lab01-capture-\$(date +%Y%m%d-%H%M%S).pcap"
DURATION=120  # seconds

echo "Starting capture on \$INTERFACE for \$DURATION seconds..."
echo "Output: \$OUTPUT_FILE"
tshark -i "\$INTERFACE" -a duration:\$DURATION -w "\$OUTPUT_FILE"
echo "Capture saved to: \$OUTPUT_FILE"
CAPTURE_SCRIPT

chmod +x "$QUICK_CAPTURE"
echo -e "${GREEN}[OK] Quick-start capture script created: $QUICK_CAPTURE${NC}"

# -------------------------------------------------------
# 10. Final status and instructions
# -------------------------------------------------------
echo ""
echo -e "${BLUE}============================================${NC}"
echo -e "${GREEN}        SETUP COMPLETE                     ${NC}"
echo -e "${BLUE}============================================${NC}"
echo ""
echo "  Next Steps:"
echo "  1. Log out and log back in (for wireshark group membership)"
echo "  2. Open Wireshark: Applications > Sniffing & Spoofing > Wireshark"
echo "  3. Select interface: ${RECOMMENDED:-eth0}"
echo "  4. Or use the quick-start script: bash $QUICK_CAPTURE"
echo "  5. Follow README.md for full project steps"
echo ""
echo "  Capture directory: $CAPTURE_DIR"
echo "  Setup log: $LOG_FILE"
echo ""
echo -e "${YELLOW}  REMINDER: Only capture traffic on networks you own or have authorization to test.${NC}"
echo ""
