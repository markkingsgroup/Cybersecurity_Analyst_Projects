# Project 01 — Network Traffic Capture and Protocol Analysis

> **MarkKings Group LLC | By Akam Dasi**
> **Difficulty:** ★ Beginner | **Estimated Time:** 2–3 Hours

---

## Scenario

You are a junior SOC analyst at MarkKings Group LLC. A team lead suspects that an employee's laptop is communicating with an unusual external server outside normal business hours. Your task is to capture live network traffic, analyze protocols, identify all external IP addresses, and locate any unencrypted credentials transmitted over the wire.

---

## Learning Objectives

By completing this project you will be able to:
- Capture live network traffic using Wireshark on Kali Linux
- Apply display filters to isolate specific protocols (HTTP, DNS, TLS, ICMP)
- Export HTTP objects from a capture
- Identify plaintext credentials in unencrypted traffic
- Write a structured one-page traffic analysis incident report

---

## Prerequisites

| Requirement | Details |
|---|---|
| VM Software | VirtualBox 7.x or VMware Workstation |
| Attacker/Analyst VM | Kali Linux 2024.x (64-bit) |
| RAM | Minimum 4 GB allocated to Kali VM |
| Disk Space | 20 GB free |
| Network Mode | VirtualBox NAT or Bridged Adapter |
| Account | Sudo/root access on Kali VM |

### Tools Required
- **Wireshark** (pre-installed on Kali Linux)
- **curl** (for traffic generation)
- **wget** (for HTTP object export testing)

---

## Lab Setup

### Step 1 — Import and Launch Kali Linux VM

1. Download the Kali Linux OVA from https://www.kali.org/get-kali/#kali-virtual-machines
2. In VirtualBox: **File > Import Appliance** > select the OVA file
3. Allocate at least 4 GB RAM and 2 CPU cores
4. Set **Network Adapter** to **NAT** (for internet access) or **Host-Only Adapter** (for isolated lab)
5. Start the VM and log in (default credentials: `kali` / `kali`)

### Step 2 — Verify Tools are Installed

Run the `setup.sh` script included in this folder:

```bash
chmod +x setup.sh
sudo ./setup.sh
```

Or manually verify:

```bash
wireshark --version
tshark --version
curl --version
```

**Expected Output:**
```
Wireshark 4.x.x
TShark (Wireshark) 4.x.x
curl 8.x.x
```

---

## Project Steps

### Step 1 — Identify Your Network Interface

Open a terminal in Kali and run:

```bash
ip addr show
# or
ifconfig
```

**Expected Output:** A list of network interfaces. You are looking for `eth0`, `ens33`, or `wlan0` — the one with an IP address like `10.0.2.x` (NAT) or `192.168.x.x`.

> **Troubleshooting:** If no interface shows an IP, run `sudo dhclient eth0` to request a DHCP address.

---

### Step 2 — Start a Packet Capture in Wireshark

**Option A — GUI:**

1. Open Wireshark: `Applications > Sniffing & Spoofing > Wireshark`
2. On the Wireshark home screen, double-click your interface (e.g., `eth0`)
3. The capture will begin immediately — you will see packets scrolling

**Option B — Command Line (tshark):**

```bash
sudo tshark -i eth0 -w /home/kali/captures/lab01-capture.pcap
```

> **Note:** Press `Ctrl+C` to stop the capture after 2–3 minutes.

**Expected Output:** Packets begin appearing. In GUI you see colored rows; in tshark you see packet counts incrementing.

> **Troubleshooting:** "Permission denied" — run Wireshark with `sudo wireshark` or add your user to the `wireshark` group: `sudo usermod -aG wireshark kali`, then log out and back in.

---

### Step 3 — Generate Network Traffic

While the capture is running, open a second terminal and generate various protocol traffic:

```bash
# HTTP traffic (unencrypted)
curl http://testphp.vulnweb.com/
curl http://neverssl.com/

# DNS traffic
nslookup google.com
nslookup facebook.com
dig +short microsoft.com

# ICMP traffic
ping -c 4 8.8.8.8
ping -c 4 1.1.1.1

# HTTPS/TLS traffic
curl https://example.com
```

Allow at least **2 minutes** of capture to collect sufficient data.

**Expected Output:** In Wireshark, you should see packets labeled HTTP, DNS, ICMP, TCP/TLS in the Protocol column.

---

### Step 4 — Stop the Capture and Save

- **GUI:** Click the red square Stop button, then **File > Save As** > save as `lab01-capture.pcap`
- **tshark:** Press `Ctrl+C` — file is already saved at the path you specified

---

### Step 5 — Apply Display Filters

In the Wireshark filter bar, type each filter and press Enter. Refer to `wireshark-filters.md` in this folder for the full reference card.

| Filter | Purpose |
|---|---|
| `http` | Show only HTTP traffic |
| `dns` | Show only DNS queries/responses |
| `tls` | Show only TLS/HTTPS traffic |
| `icmp` | Show only ICMP (ping) traffic |
| `http.request.method == "GET"` | Show only HTTP GET requests |
| `http.request.method == "POST"` | Show only HTTP POST (often contains credentials) |
| `ip.addr == 8.8.8.8` | Filter by specific IP address |
| `tcp.port == 80` | Show only traffic on port 80 |
| `frame contains "password"` | Search for the word "password" in any frame |

**Expected Output:** Each filter narrows the packet list to only matching traffic. HTTP POST requests may reveal form data including plaintext usernames and passwords.

> **Troubleshooting:** If no HTTP traffic appears, the sites may have redirected to HTTPS. Use `http://neverssl.com` which is guaranteed HTTP-only.

---

### Step 6 — Export HTTP Objects

1. In Wireshark, go to **File > Export Objects > HTTP**
2. A dialog lists all files transferred over HTTP (HTML, images, JavaScript, etc.)
3. Select all, click **Save All** to a folder like `/home/kali/captures/http-objects/`

**Expected Output:** A folder of files downloaded during your capture. Examine their content with a text editor.

---

### Step 7 — Identify Plaintext Credentials

1. Apply the filter: `http.request.method == "POST"`
2. Click any POST packet
3. Expand the **HTML Form URL Encoded** section in the packet details pane
4. Look for fields like `username`, `password`, `login`, `passwd`

**Expected Output:** If a login form was submitted over HTTP (not HTTPS), you will see the username and password in cleartext in the packet details.

---

### Step 8 — Compile the Incident Report

Using the template in `solutions/incident_report_template.md`, document:
- Date/time of capture
- Network interface used
- All unique external IP addresses observed
- Protocols identified and their traffic volume
- Any unencrypted credentials found
- Risk assessment and recommended controls

---

## Expected Deliverables

- [ ] `.pcap` capture file saved to your captures folder
- [ ] HTTP objects exported
- [ ] Completed incident report (from `solutions/incident_report_template.md`)
- [ ] Screenshots of at least 3 different protocol filters applied

---

## Common Troubleshooting

| Problem | Solution |
|---|---|
| Wireshark shows no packets | Check you selected the correct interface with an IP. Try `sudo wireshark`. |
| "Cannot open interface" error | Add user to wireshark group: `sudo usermod -aG wireshark kali` and relogin |
| No HTTP traffic visible | Use `http://neverssl.com` — most sites now redirect to HTTPS |
| Capture file very small | Generate more traffic; make sure the correct interface is selected |
| Can't see packet details | Click a packet row once, then expand the tree in the bottom pane |

---

## Key Concepts to Review

- **Protocol hierarchy**: Understand OSI layers and what layer each protocol lives on
- **TCP handshake**: Look for SYN, SYN-ACK, ACK sequences in your capture
- **DNS resolution**: Observe how a hostname resolves to an IP before HTTP request
- **TLS handshake**: See the ClientHello/ServerHello exchange in TLS streams
- **Cleartext vs Encrypted**: HTTP is cleartext; HTTPS/TLS encrypts the payload

---

## References

- [Wireshark User Guide](https://www.wireshark.org/docs/wsug_html/)
- [Wireshark Display Filter Reference](https://www.wireshark.org/docs/dfref/)
- [NeverSSL — HTTP testing](http://neverssl.com)
- [TShark Manual](https://www.wireshark.org/docs/man-pages/tshark.html)

---

*MarkKings Group LLC | By Akam Dasi | Project 01 — Network Traffic Capture and Protocol Analysis*
