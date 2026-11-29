# Task 1: Basic Network Sniffer (CAMELEON)

A network traffic analyzer written in Python. It captures packets from a network interface or a PCAP file, breaks each packet into its layers, groups packets into connections and points out behaviour that looks suspicious. Results appear in the terminal and in a web dashboard.

Built for **CodeAlpha Cybersecurity Internship, Task 1**. The full written report is in [`Task1_Report.pdf`](Task1_Report.pdf).

## What it does

- Captures live traffic with Scapy, with an optional BPF filter, and saves it to a PCAP file
- Reads Ethernet, IPv4, IPv6, ARP, TCP, UDP, ICMP and ICMPv6 headers
- Names the protocol of each packet (DNS, DHCP, NTP, HTTP, TLS, SSH, QUIC and others)
- Records payload length, a text preview and entropy, a measure of how random the bytes look
- Groups packets into two-way connections and follows the TCP handshake
- Raises alerts for port scans, SYN floods, ping sweeps, ARP spoofing and spoofing indicators, each with its evidence
- Shows everything in a dashboard and writes HTML reports

## Install

Tested on Ubuntu.

```bash
sudo apt install -y python3-venv python3-pip libpcap-dev tcpdump
git clone https://github.com/rihab1236ach/CodeAlpha_CAMELEON.git
cd CodeAlpha_CAMELEON/Task1_Basic_Network_Sniffer
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

Run these from the `Task1_Basic_Network_Sniffer` folder. Capture needs administrator rights, so use `sudo` with the virtual environment's Python.

```bash
# capture 20 packets on port 80 and save them
sudo ./.venv/bin/python -m cameleon.cli sniff -i ens33 -f "tcp port 80" -c 20 -s capture.pcap

# show a saved capture (no sudo needed)
python -m cameleon.cli read capture.pcap
```

Options for `sniff`: `-i` interface, `-f` BPF filter, `-c` packet count, `-t` time limit in seconds, `-s` file to save. Press Ctrl+C to stop at any time.

Start the dashboard and open http://127.0.0.1:8000:

```bash
sudo ./.venv/bin/python -m dashboard.server
```

Use **Start capture** for live traffic or **Load PCAP** for a saved file. Without `sudo` the dashboard still opens PCAP files. An earlier, simpler Streamlit version is in `dashboard/app.py`.

## Detection rules

| Rule | What it looks for | Default trigger |
|---|---|---|
| Port scan | One source sends SYN-only packets to many ports | 15 ports within 10 s |
| SYN flood | Many SYN packets to one service, few handshakes finish | 100 SYN within 5 s |
| Ping sweep | One source pings many hosts | 10 hosts within 10 s |
| ARP spoofing | One IP announced by two or more MAC addresses | 2 MAC addresses |
| Spoofed source indicators | Invalid source addresses, very different TTL values | TTL spread of 32 |
| Unsolicited SYN-ACK | Replies to connections the host never opened | 5 replies |

Alerts are indicators to check, not proof of an attack. Thresholds can be changed in the dashboard (Settings) or in `config/rules.yaml`.

## Folder structure
cameleon/
models.py the Packet record
capture/ live capture and PCAP reading
dissect/ layer decoding, payload analysis, protocol naming
flows/ connection key and flow tracking
detection/ detection rules and settings
reporting/ statistics and report files
priority.py queue priority (written, not yet connected)
cli.py, output.py command-line commands and display
dashboard/ web server and pages
config/rules.yaml detection settings
Task1_Report.pdf project report

## Current limits

- Protocol names come from Scapy's decoding, payload signatures and port tables. It recognises far fewer protocols than Wireshark.
- Fields inside HTTP and TLS, such as the host name, are not extracted yet.
- Encrypted traffic is not decrypted. The entropy check is only a guess.
- Results are kept in memory, not in a database.
- The queue priority module is not yet connected to the capture loop.

Only capture traffic on networks you own or have permission to monitor.
