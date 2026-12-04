# Windows Event Log labs

## Requirements
- Windows Event Viewer, or Splunk with the Splunk Add-on for Windows (to query EVTX with SPL), to open/query `.evtx` files.
- `python-evtx` or `Get-WinEvent` as lighter CLI alternatives.

## Datasets
- **evtx-attack-samples/** — https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES (single EVTX samples per attack technique, good for focused detection-engineering writeups)
- **security-datasets/** — https://github.com/OTRF/Security-Datasets (larger replayable datasets, often paired with Mordor/ATT&CK mappings)

## Workflow
1. Download the sample(s) for a technique into `<dataset>/data/` (gitignored).
2. Load into Windows Event Viewer or Splunk and inspect the relevant Event IDs.
3. Note which Event IDs / fields are the detection signal and why.
4. Write the findings up in `writeups/`, mapping to the MITRE ATT&CK technique.
