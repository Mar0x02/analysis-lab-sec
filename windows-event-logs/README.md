# Lab Windows Event Log

## Requirements
- Windows Event Viewer, atau Splunk dengan Splunk Add-on for Windows (buat query
  EVTX pakai SPL), buat buka/query file `.evtx`.
- `python-evtx` atau `Get-WinEvent` sebagai alternatif CLI yang lebih ringan.

## Dataset
- **evtx-attack-samples/** — https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES
  (sampel EVTX satuan per teknik serangan, cocok buat writeup detection-engineering
  yang fokus)
- **security-datasets/** — https://github.com/OTRF/Security-Datasets (dataset lebih
  besar yang bisa di-replay, biasanya dipasangkan dengan Mordor/pemetaan ATT&CK)

## Alur kerja
1. Download sampel buat satu teknik ke `<dataset>/data/` (di-gitignore).
2. Buka di Windows Event Viewer atau Splunk, cek Event ID yang relevan.
3. Catat Event ID/field mana yang jadi sinyal deteksi dan kenapa.
4. Tulis temuannya di `writeups/`, dipetakan ke teknik MITRE ATT&CK-nya.
