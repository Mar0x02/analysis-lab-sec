# Analysis Part 1 — EventID 1, `WAYNECORPINC\bob.smith`

Status: **analisis sebagian, belum jadi writeup final.** Folder ini catatan kerja buat
lab `splunk/botsv1`, belum dipindah ke `writeups/` karena masih ada bagian yang belum
ditelusuri (lihat "Belum dikerjakan" di bawah). Sumber mentahnya ada di `scratchpad/`
(`Mapping User 1.md`, `timeline.md`, `bedah code.md`).

## Breakdown awal

`sourcetype=XmlWinEventLog` di index `botsv1`, breakdown by `EventID`:

| EventID | Jumlah |
|---|---|
| 1 | 767 |
| 2 | 1.434 |
| 3 | 99.320 |
| 5 | 684 |
| 6 | 18 |
| 7 | 168.374 |

![Breakdown EventID XmlWinEventLog](../assets/botsv1-eventid-breakdown-xmlwineventlog.png)

> Update: angka "270" yang disebut di awal **bukan** hasil query Splunk — itu ketemu pas
> bedah payload VBS-nya (`scratchpad/artifact-code.md`): ada pemanggilan `MA(270)` yang
> artinya sleep ~270 detik (time-based evasion, T1497.003). Breakdown EventID di atas
> tetap valid apa adanya.

Fokus part 1 ini: **EventID 1 (process creation)**, difilter per user:

```
index=botsv1 sourcetype=XmlWinEventLog EventID=1
| stats count by User
| sort -count
```

| User | Count |
|---|---|
| NT AUTHORITY\SYSTEM | 351 |
| **WAYNECORPINC\bob.smith** | **205** |
| NT AUTHORITY\IUSR | 54 |
| NT AUTHORITY\NETWORK SERVICE | 53 |
| WAYNECORPINC\Administrator | 41 |
| IIS APPPOOL\joomla | 34 |
| NT AUTHORITY\LOCAL SERVICE | 26 |
| Window Manager\DWM-3 | 2 |
| IIS APPPOOL\DefaultAppPool | 1 |

![Breakdown User EventID 1](../assets/botsv1-eventid1-user-breakdown.png)

`bob.smith` dipilih karena process tree di bawah user ini mengandung rantai infeksi
ransomware yang jelas (macro → dropper → payload → inhibit recovery → ransom note).

## Temuan

Rantai serangan lengkap (proses, timestamp, command line) ada di [`timeline.md`](timeline.md).
Ringkasnya:

1. `WINWORD.EXE` buka macro template `D:\Miranda_Tate_unveiled.dotm` (T1137.001)
2. Macro spawn `cmd.exe` yang nulis array junk-code jadi file `.vbs` di `%APPDATA%`
   (T1059.003, T1027.016), VBS-nya juga pakai sandbox evasion: loop dummy 93.961.822
   iterasi + sleep ~270 detik (T1497.003)
3. `wscript.exe` jalanin dropper VBS tersebut (T1059.005), yang lalu coba download payload
   berkedok `.jpg` (polyglot JPEG, payload di offset 9673) dari primary C2
   `solidaritedeproximite.org` — **gagal, 404** — lalu fallback ke IP hardcoded
   `92.222.104.182` — **berhasil, 206 Partial Content** (T1071.001, T1105, T1027, T1008 —
   fallback channel, 2 endpoint hardcoded di kode).
   Dikonfirmasi langsung lewat EventID 3 + `stream:http` + `suricata`, lihat
   `timeline.md` bagian "Investigasi EventID 3"
4. Dropper jalanin payload `121214.tmp` (SHA256 `37397f8d...f262b`, VT 55/69, family
   Cerber/Fimal/Cbpk) lalu hapus jejaknya (T1036.005, T1070.004)
5. Payload rename diri jadi `osk.exe` di folder GUID (T1036.005), lalu spawn `explorer.exe`
   yang cuma hidup ~21 detik sebelum di-terminate bareng proses `osk.exe` yang
   memanggilnya (T1055 — dugaan dari pola behavior, bukan hollowing yang dikonfirmasi
   lewat memory evidence). Selama hidup, `explorer.exe` sempat jadi parent
   `AdapterTroubleshooter.exe`, yang kemudian spawn ulang `osk.exe` — dikonfirmasi SHA256
   + IMPHASH identik sama instance `osk.exe` sebelumnya, jadi ini file yang sama
   melanjutkan chain lewat parent baru (T1036.005, T1036.009 — break process tree
   lewat `explorer.exe` buat ngaburin lineage asli). Detail di `timeline.md` bagian
   "Investigasi process hollowing (dugaan) `explorer.exe`"
6. Hapus shadow copy via `wmic` dan `vssadmin`, matikan recovery mode via `bcdedit`
   (T1047, T1490)
7. `osk.exe` hapus entry ZoneMap (proxy bypass/intranet exclusion) di registry (T1112),
   lalu ±2 detik kemudian mulai beacon UDP ke ratusan IP di `85.93.0.0/16:6892` selama
   ~26 menit (16:49:27–17:15:31, 48.197 event) — dikonfirmasi C2 checkin Cerber lewat
   3 sumber independen (EventID 3, Fortigate `fgt_utm`, Suricata) (T1095). Traffic
   berhenti 2 detik setelah `osk.exe` di-`taskkill` (poin 9), menguatkan atribusi ke
   proses ini. Detail di `timeline.md` bagian "Investigasi C2 checkin pasca-eksekusi"
8. Tampilkan ransom note `# DECRYPT MY FILES #` (txt + vbs) (T1491.001)
9. Bersih-bersih proses terakhir (T1070.004)

Pembedahan payload stager VBS (deobfuscation array junk-code → logic aslinya: decode
string, download via HTTP request object, simpan file pakai stream object, eksekusi via
shell) ada di `scratchpad/bedah code.md`, hasil akhirnya (IOC + mapping ATT&CK dari kode)
dirangkum di `scratchpad/artifact-code.md`. Script Python pendukung (statis, **tidak ada
eksekusi/request jaringan nyata**) ada di [`scripts/`](scripts/):
[`vbs-xor-decode.py`](scripts/vbs-xor-decode.py) (replikasi fungsi decode XOR `A9y`).

## Status part 2

Semua item "belum dikerjakan" di bawah ini udah selesai:
- **EventID 3 lanjutan** — pivot ke C2 download (poin 3) dan C2 checkin pasca-eksekusi
  (poin 7) kelar.
- **Dugaan process hollowing `explorer.exe`** — kelar (poin 5): bukan hollowing
  (gak ada bukti memory operation di dataset ini), tapi `explorer.exe` dipakai
  short-lived sebagai parent buat break process tree, dikonfirmasi lewat EventID 1+5.

Sisa buat part 2: **jalur masuk macro** — belum jelas gimana
`Miranda_Tate_unveiled.dotm` sampai ke `D:\`. Belum ketemu sourcetype/log yang nunjukin
vektor pengiriman awalnya (sempat dikira ada log SMTP, ternyata salah lihat) — masih
perlu ditelusuri dari nol.
- **Jalur masuk macro** — belum jelas gimana `Miranda_Tate_unveiled.dotm` sampai ke
  `D:\`. Belum ketemu sourcetype/log yang nunjukin vektor pengiriman awalnya (sempat
  dikira ada log SMTP, ternyata salah lihat) — masih perlu ditelusuri dari nol.

Begitu bagian-bagian di atas selesai, baru dirangkum ulang jadi satu writeup final di
`writeups/` pakai `writeups/TEMPLATE.md`.
