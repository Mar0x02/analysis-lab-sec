# Wireshark lab

## Requirements
- Wireshark (or `tshark` for CLI/scripted analysis).

## Datasets
None of the starred GitHub repos used for this project are PCAP repositories, so PCAPs
need to come from a separate public source, e.g.:
- https://www.malware-traffic-analysis.net/ — malware/C2 PCAPs with write-ups to compare against
- https://www.netresec.com/?page=PcapFiles — curated list of public PCAP repositories

## Workflow
1. Download a case's PCAP into `data/` (gitignored).
2. Open in Wireshark, apply display filters, follow streams, export objects as needed.
3. Save any reusable display filters / `tshark` commands under `filters/`.
4. Write the findings up in `writeups/`.
