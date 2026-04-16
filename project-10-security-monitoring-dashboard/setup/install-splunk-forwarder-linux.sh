#!/bin/bash
# ============================================================
# install-splunk-forwarder-linux.sh
# Project 10: Security Monitoring Dashboard (Capstone)
# MarkKings Group LLC | By Akam Dasi
#
# PURPOSE: Installs and configures Splunk Universal Forwarder
#          on Ubuntu/Debian Linux to forward auth logs, syslog,
#          and UFW logs to a Splunk indexer.
#
# USAGE:   sudo ./install-splunk-forwarder-linux.sh
#
# REQUIRES: Internet access for download, or pre-download installer
# ============================================================

set -euo pipefail

# -------------------------------------------------------
# Configuration — Edit These
# -------------------------------------------------------
SPLUNK_SERVER="192.168.56.1"     # Your Splunk server IP
SPLUNK_PORT="9997"               # Splunk receiving port
SPLUNK_INDEX="linux_logs"        # Index for Linux logs
UF_VERSION="9.2.0"
UF_BUILD="e9664af3d956"          # Check latest at splunk.com
UF_INSTALLER="splunkforwarder-${UF_VERSION}-${UF_BUILD}-linux-2.6-amd64.deb"
UF_DOWNLOAD_URL="https://download.splunk.com/products/universalforwarder/releases/${UF_VERSION}/linux/${UF_INSTALLER}"
UF_HOME="/opt/splunkforwarder"
UF_ADMIN_PASS="MarkKings2024!"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}============================================================${NC}"
echo -e "${BLUE}  Splunk Universal Forwarder Setup — Linux                  ${NC}"
echo -e "${BLUE}  MarkKings Group LLC | By Akam Dasi                        ${NC}"
echo -e "${BLUE}  Project 10: Security Monitoring Dashboard                 ${NC}"
echo -e "${BLUE}============================================================${NC}"
echo ""
echo -e "  Splunk Server:   ${YELLOW}$SPLUNK_SERVER:$SPLUNK_PORT${NC}"
echo -e "  Linux Index:     ${YELLOW}$SPLUNK_INDEX${NC}"
echo ""

if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}[ERROR] Must be run as root: sudo ./install-splunk-forwarder-linux.sh${NC}"
    exit 1
fi

# -------------------------------------------------------
# 1. Download Splunk UF
# -------------------------------------------------------
echo -e "${YELLOW}[*] Checking for Splunk UF installer...${NC}"
if [[ ! -f "/tmp/$UF_INSTALLER" ]]; then
    echo -e "${YELLOW}[*] Downloading from $UF_DOWNLOAD_URL${NC}"
    echo "    (If download fails, get the .deb from https://www.splunk.com/download/universalforwarder)"
    
    if wget -O "/tmp/$UF_INSTALLER" "$UF_DOWNLOAD_URL" 2>&1; then
        echo -e "${GREEN}[OK] Download complete.${NC}"
    else
        echo -e "${RED}[ERROR] Download failed. Download manually and place at /tmp/$UF_INSTALLER${NC}"
        exit 1
    fi
else
    echo -e "${GREEN}[OK] Installer found: /tmp/$UF_INSTALLER${NC}"
fi

# -------------------------------------------------------
# 2. Install Splunk UF
# -------------------------------------------------------
echo -e "${YELLOW}[*] Installing Splunk Universal Forwarder...${NC}"

dpkg -i "/tmp/$UF_INSTALLER" 2>&1

echo -e "${GREEN}[OK] Splunk UF installed at $UF_HOME${NC}"

# -------------------------------------------------------
# 3. Accept license and set admin password
# -------------------------------------------------------
echo -e "${YELLOW}[*] Configuring Splunk UF...${NC}"
"$UF_HOME/bin/splunk" start --accept-license --answer-yes \
    --no-prompt \
    --seed-passwd "$UF_ADMIN_PASS" 2>&1 || true

sleep 5

# -------------------------------------------------------
# 4. Configure inputs.conf
# -------------------------------------------------------
mkdir -p "$UF_HOME/etc/system/local"

cat > "$UF_HOME/etc/system/local/inputs.conf" <<INPUTS
# inputs.conf — Splunk Universal Forwarder (Linux)
# MarkKings Group LLC | By Akam Dasi
# Project 10: Security Monitoring Dashboard

# ---- Authentication Log (SSH, sudo, PAM) ----
[monitor:///var/log/auth.log]
disabled = false
index = $SPLUNK_INDEX
sourcetype = linux_secure
blacklist = \.gz$

# ---- Syslog ----
[monitor:///var/log/syslog]
disabled = false
index = $SPLUNK_INDEX
sourcetype = syslog
blacklist = \.gz$

# ---- UFW Firewall Log ----
[monitor:///var/log/ufw.log]
disabled = false
index = $SPLUNK_INDEX
sourcetype = linux_ufw
blacklist = \.gz$

# ---- Kern Log (kernel messages) ----
[monitor:///var/log/kern.log]
disabled = false
index = $SPLUNK_INDEX
sourcetype = linux_kern
blacklist = \.gz$

# ---- Dpkg log (package changes) ----
[monitor:///var/log/dpkg.log]
disabled = false
index = $SPLUNK_INDEX
sourcetype = linux_dpkg
blacklist = \.gz$

# ---- Apache/Nginx access (if installed) ----
[monitor:///var/log/apache2/access.log]
disabled = false
index = $SPLUNK_INDEX
sourcetype = access_combined
blacklist = \.gz$

[monitor:///var/log/nginx/access.log]
disabled = false
index = $SPLUNK_INDEX
sourcetype = access_combined
blacklist = \.gz$
INPUTS

echo -e "${GREEN}[OK] inputs.conf configured.${NC}"

# -------------------------------------------------------
# 5. Configure outputs.conf
# -------------------------------------------------------
cat > "$UF_HOME/etc/system/local/outputs.conf" <<OUTPUTS
# outputs.conf — Splunk Universal Forwarder (Linux)
# MarkKings Group LLC | By Akam Dasi

[tcpout]
defaultGroup = splunk-indexer
disabled = false

[tcpout:splunk-indexer]
server = $SPLUNK_SERVER:$SPLUNK_PORT

[tcpout-server://$SPLUNK_SERVER:$SPLUNK_PORT]
OUTPUTS

echo -e "${GREEN}[OK] outputs.conf configured.${NC}"

# -------------------------------------------------------
# 6. Enable Splunk UF as system service
# -------------------------------------------------------
echo -e "${YELLOW}[*] Enabling Splunk UF to start at boot...${NC}"
"$UF_HOME/bin/splunk" enable boot-start -systemd-managed 0 2>/dev/null || \
"$UF_HOME/bin/splunk" enable boot-start 2>/dev/null || true
echo -e "${GREEN}[OK] Boot start enabled.${NC}"

# -------------------------------------------------------
# 7. Restart Splunk UF
# -------------------------------------------------------
echo -e "${YELLOW}[*] Restarting Splunk UF...${NC}"
"$UF_HOME/bin/splunk" restart 2>&1 | tail -5

sleep 5

# Verify running
if "$UF_HOME/bin/splunk" status 2>/dev/null | grep -q "splunkd is running"; then
    echo -e "${GREEN}[OK] Splunk UF is running.${NC}"
else
    echo -e "${YELLOW}[WARN] Check status manually: $UF_HOME/bin/splunk status${NC}"
fi

# -------------------------------------------------------
# 8. Enable UFW and generate some logs for testing
# -------------------------------------------------------
echo -e "${YELLOW}[*] Ensuring UFW is enabled for log generation...${NC}"
ufw --force enable 2>/dev/null || true
ufw logging on 2>/dev/null || true
echo -e "${GREEN}[OK] UFW logging enabled.${NC}"

# -------------------------------------------------------
# Final Instructions
# -------------------------------------------------------
echo ""
echo -e "${BLUE}============================================================${NC}"
echo -e "${GREEN}  SETUP COMPLETE${NC}"
echo -e "${BLUE}============================================================${NC}"
echo ""
echo "  Next Steps:"
echo "  1. On Splunk server: Settings > Forwarding and Receiving"
echo "     > Configure Receiving > Add $SPLUNK_PORT"
echo "  2. Create index '$SPLUNK_INDEX' in Splunk"
echo "  3. Verify data: index=$SPLUNK_INDEX | head 10"
echo ""
echo "  Log file: $UF_HOME/var/log/splunk/splunkd.log"
echo "  Status:   $UF_HOME/bin/splunk status"
echo ""
echo -e "  ${YELLOW}MarkKings Group LLC | By Akam Dasi${NC}"
echo ""
