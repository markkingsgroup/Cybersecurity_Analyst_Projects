#!/bin/bash
# ============================================================
# recon.sh — Automated Penetration Test Reconnaissance Script
# Project 06: Home Lab Penetration Test (End-to-End)
# MarkKings Group LLC | By Akam Dasi
#
# PURPOSE: Performs structured, automated network reconnaissance
#          against a target IP/subnet using Nmap. Outputs all
#          results to timestamped files.
#
# USAGE:   sudo ./recon.sh <target_ip_or_subnet>
#          Example: sudo ./recon.sh 192.168.56.101
#          Example: sudo ./recon.sh 192.168.56.0/24
#
# OUTPUT:  ./recon-output/ directory with all scan results
#
# WARNING: AUTHORIZED LAB USE ONLY.
#          Never run against systems without written permission.
# ============================================================

set -euo pipefail

# -------------------------------------------------------
# Configuration
# -------------------------------------------------------
TARGET="${1:-}"
TIMESTAMP=$(date +"%Y%m%d-%H%M%S")
OUTPUT_DIR="recon-output-$TIMESTAMP"
LOG_FILE="$OUTPUT_DIR/recon.log"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# -------------------------------------------------------
# Input validation
# -------------------------------------------------------
if [[ -z "$TARGET" ]]; then
    echo -e "${RED}[ERROR] Usage: sudo ./recon.sh <target_ip_or_subnet>${NC}"
    echo "  Example: sudo ./recon.sh 192.168.56.101"
    echo "  Example: sudo ./recon.sh 192.168.56.0/24"
    exit 1
fi

if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}[ERROR] Nmap SYN scans require root. Run: sudo ./recon.sh $TARGET${NC}"
    exit 1
fi

# -------------------------------------------------------
# Safety reminder
# -------------------------------------------------------
echo -e "${RED}============================================================${NC}"
echo -e "${RED}  AUTHORIZED LAB USE ONLY                                   ${NC}"
echo -e "${RED}  Target: $TARGET                                           ${NC}"
echo -e "${RED}============================================================${NC}"
echo ""
echo -n "Confirm this is an authorized lab target (yes/no): "
read CONFIRM
if [[ "$CONFIRM" != "yes" ]]; then
    echo "Aborted."
    exit 0
fi

# -------------------------------------------------------
# Setup
# -------------------------------------------------------
mkdir -p "$OUTPUT_DIR"

echo "" | tee "$LOG_FILE"
echo "============================================================" | tee -a "$LOG_FILE"
echo "  RECONNAISSANCE REPORT" | tee -a "$LOG_FILE"
echo "  MarkKings Group LLC | By Akam Dasi" | tee -a "$LOG_FILE"
echo "  Project 06: Home Lab Penetration Test" | tee -a "$LOG_FILE"
echo "" | tee -a "$LOG_FILE"
echo "  Target:   $TARGET" | tee -a "$LOG_FILE"
echo "  Date:     $(date)" | tee -a "$LOG_FILE"
echo "  Tester:   Akam Dasi" | tee -a "$LOG_FILE"
echo "  Output:   $OUTPUT_DIR/" | tee -a "$LOG_FILE"
echo "============================================================" | tee -a "$LOG_FILE"

START_TIME=$(date +%s)

# -------------------------------------------------------
# PHASE 1: Host Discovery
# -------------------------------------------------------
echo "" | tee -a "$LOG_FILE"
echo -e "${BLUE}[PHASE 1] Host Discovery${NC}" | tee -a "$LOG_FILE"
echo "------------------------------------------------------------" | tee -a "$LOG_FILE"

echo -e "${YELLOW}[*] Running ping sweep on $TARGET...${NC}"
nmap -sn "$TARGET" -oN "$OUTPUT_DIR/01-host-discovery.txt" 2>&1 | tee -a "$LOG_FILE"
echo -e "${GREEN}[OK] Host discovery saved: $OUTPUT_DIR/01-host-discovery.txt${NC}"

# Extract live hosts
LIVE_HOSTS=$(grep "Nmap scan report for" "$OUTPUT_DIR/01-host-discovery.txt" | awk '{print $NF}' | tr -d '()')
HOST_COUNT=$(echo "$LIVE_HOSTS" | grep -c '.' || true)
echo -e "${GREEN}[*] Live hosts found: $HOST_COUNT${NC}" | tee -a "$LOG_FILE"
echo "$LIVE_HOSTS" | tee -a "$LOG_FILE"

# -------------------------------------------------------
# PHASE 2: Service/Version Scan (Top 1000 ports)
# -------------------------------------------------------
echo "" | tee -a "$LOG_FILE"
echo -e "${BLUE}[PHASE 2] Service & Version Scan${NC}" | tee -a "$LOG_FILE"
echo "------------------------------------------------------------" | tee -a "$LOG_FILE"

echo -e "${YELLOW}[*] Running -sV -sC -O scan on $TARGET (this may take 3-5 min)...${NC}"
nmap -sV -sC -O -T4 "$TARGET" \
    -oN "$OUTPUT_DIR/02-service-scan.txt" \
    -oX "$OUTPUT_DIR/02-service-scan.xml" \
    2>&1 | tee -a "$LOG_FILE"
echo -e "${GREEN}[OK] Service scan saved: $OUTPUT_DIR/02-service-scan.txt${NC}"

# -------------------------------------------------------
# PHASE 3: Full Port Scan (All 65535 ports)
# -------------------------------------------------------
echo "" | tee -a "$LOG_FILE"
echo -e "${BLUE}[PHASE 3] Full Port Scan (all 65535 ports)${NC}" | tee -a "$LOG_FILE"
echo "------------------------------------------------------------" | tee -a "$LOG_FILE"

echo -e "${YELLOW}[*] Running full port scan on $TARGET (this may take 5-10 min)...${NC}"
nmap -p- -T4 --open "$TARGET" \
    -oN "$OUTPUT_DIR/03-fullport-scan.txt" \
    2>&1 | tee -a "$LOG_FILE"
echo -e "${GREEN}[OK] Full port scan saved: $OUTPUT_DIR/03-fullport-scan.txt${NC}"

# -------------------------------------------------------
# PHASE 4: Vulnerability Scan (Nmap Scripts)
# -------------------------------------------------------
echo "" | tee -a "$LOG_FILE"
echo -e "${BLUE}[PHASE 4] Vulnerability Scan${NC}" | tee -a "$LOG_FILE"
echo "------------------------------------------------------------" | tee -a "$LOG_FILE"

echo -e "${YELLOW}[*] Running Nmap vuln scripts on $TARGET (this may take 5-15 min)...${NC}"
nmap --script vuln -T4 "$TARGET" \
    -oN "$OUTPUT_DIR/04-vuln-scan.txt" \
    2>&1 | tee -a "$LOG_FILE"
echo -e "${GREEN}[OK] Vuln scan saved: $OUTPUT_DIR/04-vuln-scan.txt${NC}"

# -------------------------------------------------------
# PHASE 5: Targeted Protocol Scans
# -------------------------------------------------------
echo "" | tee -a "$LOG_FILE"
echo -e "${BLUE}[PHASE 5] Targeted Protocol Scans${NC}" | tee -a "$LOG_FILE"
echo "------------------------------------------------------------" | tee -a "$LOG_FILE"

# FTP - vsftpd backdoor check
echo -e "${YELLOW}[*] Checking FTP (vsftpd backdoor)...${NC}"
nmap --script ftp-vsftpd-backdoor,ftp-anon,ftp-brute \
    -p 21 "$TARGET" \
    -oN "$OUTPUT_DIR/05-ftp-scan.txt" 2>&1 | tee -a "$LOG_FILE"

# SMB checks
echo -e "${YELLOW}[*] Checking SMB...${NC}"
nmap --script smb-vuln-ms17-010,smb-vuln-cve2009-3103,smb-os-discovery,smb-enum-users,smb-enum-shares \
    -p 445,139 "$TARGET" \
    -oN "$OUTPUT_DIR/05-smb-scan.txt" 2>&1 | tee -a "$LOG_FILE"

# HTTP checks
echo -e "${YELLOW}[*] Checking HTTP...${NC}"
nmap --script http-title,http-headers,http-methods,http-enum,http-shellshock \
    -p 80,8080,8443,443 "$TARGET" \
    -oN "$OUTPUT_DIR/05-http-scan.txt" 2>&1 | tee -a "$LOG_FILE"

# SSH version check
echo -e "${YELLOW}[*] Checking SSH...${NC}"
nmap --script ssh-auth-methods,ssh2-enum-algos \
    -p 22 "$TARGET" \
    -oN "$OUTPUT_DIR/05-ssh-scan.txt" 2>&1 | tee -a "$LOG_FILE"

# MySQL check
echo -e "${YELLOW}[*] Checking MySQL...${NC}"
nmap --script mysql-empty-password,mysql-info,mysql-databases \
    -p 3306 "$TARGET" \
    -oN "$OUTPUT_DIR/05-mysql-scan.txt" 2>&1 | tee -a "$LOG_FILE"

echo -e "${GREEN}[OK] Targeted scans complete.${NC}"

# -------------------------------------------------------
# PHASE 6: Generate Summary Report
# -------------------------------------------------------
echo "" | tee -a "$LOG_FILE"
echo -e "${BLUE}[PHASE 6] Generating Summary Report${NC}" | tee -a "$LOG_FILE"
echo "------------------------------------------------------------" | tee -a "$LOG_FILE"

SUMMARY_FILE="$OUTPUT_DIR/RECON-SUMMARY.txt"
cat > "$SUMMARY_FILE" <<SUMMARY
============================================================
  RECONNAISSANCE SUMMARY
  MarkKings Group LLC | By Akam Dasi
  Project 06: Home Lab Penetration Test
  Target: $TARGET
  Date: $(date)
============================================================

LIVE HOSTS DISCOVERED:
$(grep "Nmap scan report for" "$OUTPUT_DIR/01-host-discovery.txt" 2>/dev/null || echo "  See 01-host-discovery.txt")

OPEN PORTS (Top 1000):
$(grep "^[0-9]*/tcp.*open\|^[0-9]*/udp.*open" "$OUTPUT_DIR/02-service-scan.txt" 2>/dev/null | head -40 || echo "  See 02-service-scan.txt")

SERVICES DETECTED:
$(grep "^[0-9]*/tcp.*open" "$OUTPUT_DIR/02-service-scan.txt" 2>/dev/null | awk '{print "  " $0}' || echo "  See 02-service-scan.txt")

OS DETECTION:
$(grep "OS details\|OS guesses\|Running:" "$OUTPUT_DIR/02-service-scan.txt" 2>/dev/null | head -5 || echo "  See 02-service-scan.txt")

VULNERABILITIES FOUND:
$(grep "VULNERABLE\|CVE-\|HIGH\|CRITICAL" "$OUTPUT_DIR/04-vuln-scan.txt" 2>/dev/null | head -20 || echo "  See 04-vuln-scan.txt")

FILES GENERATED:
  01-host-discovery.txt   — Ping sweep results
  02-service-scan.txt     — Service/version scan
  02-service-scan.xml     — Service scan (XML format)
  03-fullport-scan.txt    — All 65535 ports
  04-vuln-scan.txt        — Nmap vulnerability scripts
  05-ftp-scan.txt         — FTP / vsftpd checks
  05-smb-scan.txt         — SMB vulnerability checks
  05-http-scan.txt        — HTTP enumeration
  05-ssh-scan.txt         — SSH checks
  05-mysql-scan.txt       — MySQL checks
  RECON-SUMMARY.txt       — This summary

NEXT STEPS:
  1. Review 04-vuln-scan.txt for exploitable vulnerabilities
  2. Select critical findings to exploit in Metasploit
  3. Document findings in solutions/findings-template.md
  4. Proceed to exploitation phase

MarkKings Group LLC | By Akam Dasi
============================================================
SUMMARY

END_TIME=$(date +%s)
DURATION=$((END_TIME - START_TIME))
echo "" | tee -a "$LOG_FILE"
echo -e "${BLUE}============================================================${NC}"
echo -e "${GREEN}  RECONNAISSANCE COMPLETE${NC}"
echo -e "${BLUE}============================================================${NC}"
echo "  Duration:  $((DURATION / 60)) minutes $((DURATION % 60)) seconds"
echo "  Output:    $OUTPUT_DIR/"
echo "  Summary:   $SUMMARY_FILE"
echo ""
echo -e "${YELLOW}  NEXT STEP: Review $OUTPUT_DIR/04-vuln-scan.txt for exploits${NC}"
echo -e "${YELLOW}  Then launch Metasploit: msfconsole${NC}"
echo ""
