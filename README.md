# Security Analysis Lab — Portfolio

Hands-on SOC/DFIR analysis writeups built on public attack datasets. Each lab picks a
public dataset, works it through a real tool (Splunk, Wireshark, …), and documents
findings as an incident-style writeup.

## Labs

| Lab | Tool | Dataset | Status |
|---|---|---|---|
| [splunk/botsv1](splunk/botsv1) | Splunk | Splunk BOTS v1 | not started |
| [splunk/botsv2](splunk/botsv2) | Splunk | Splunk BOTS v2 | not started |
| [splunk/botsv3](splunk/botsv3) | Splunk | Splunk BOTS v3 | not started |
| [splunk/attack_data](splunk/attack_data) | Splunk | splunk/attack_data | not started |
| [wireshark](wireshark) | Wireshark | public PCAP samples | not started |
| [windows-event-logs](windows-event-logs) | Windows Event Viewer / Splunk | EVTX-ATTACK-SAMPLES, Security-Datasets | not started |

Writeups live in [writeups/](writeups), one per completed case, linked back to its lab.

## How a lab works

1. Pick a case/dataset inside a lab folder.
2. Download the raw dataset yourself from its upstream source (see that lab's README) —
   raw data isn't committed to this repo.
3. Analyze it with the lab's tool.
4. Write the findings up using [writeups/TEMPLATE.md](writeups/TEMPLATE.md).
5. Commit.
