# Splunk labs

## Requirements
- Splunk Enterprise (free dev license, no cluster needed) — single instance is enough.
- A few GB of free disk per dataset (BOTS datasets are multi-GB).
- A Linux host/VM to run it on (Splunk Linux is amd64/x86_64 only — no ARM build). See
  [VM-SETUP.md](VM-SETUP.md) for a VirtualBox + Ubuntu Server walkthrough on Windows.

## Datasets
- **botsv1/** — https://github.com/splunk/botsv1 (Boss of the SOC v1)
- **botsv2/** — https://github.com/splunk/botsv2 (Boss of the SOC v2)
- **botsv3/** — https://github.com/splunk/botsv3 (Boss of the SOC v3)
- **attack_data/** — https://github.com/splunk/attack_data (curated per-technique datasets, smaller/faster to start with)

Each has its own README with the exact download/import steps once a case is picked.

## Workflow
1. Download the dataset into `<labname>/data/` (gitignored).
2. Import into Splunk as its own index (don't dump into `main`).
3. Work the scenario's published questions, or pick a MITRE ATT&CK technique from
   `attack_data` and hunt it with SPL.
4. Save the SPL queries used under `<labname>/queries/`.
5. Write the findings up in `writeups/`.
