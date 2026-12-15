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
   `92.222.104.182` — **berhasil, 206 Partial Content** (T1071.001, T1105, T1027).
   Dikonfirmasi langsung lewat EventID 3 + `stream:http` + `suricata`, lihat
   `timeline.md` bagian "Investigasi EventID 3"
4. Dropper jalanin payload `121214.tmp` (SHA256 `37397f8d...f262b`, VT 55/69, family
   Cerber/Fimal/Cbpk) lalu hapus jejaknya (T1036.005, T1070.004)
5. Payload rename diri jadi `osk.exe` di folder GUID, sempat muncul proses `explorer.exe`
   dan `AdapterTroubleshooter.exe` yang polanya mirip process hollowing / masquerade
   (T1055.012 — dugaan, belum terbukti; T1036.005; T1036.009)
6. Hapus shadow copy via `wmic` dan `vssadmin`, matikan recovery mode via `bcdedit`
   (T1047, T1490)
7. Tampilkan ransom note `# DECRYPT MY FILES #` (txt + vbs) (T1491.001)
8. Bersih-bersih proses terakhir (T1070.004)

Pembedahan payload stager VBS (deobfuscation array junk-code → logic aslinya: decode
string, download via HTTP request object, simpan file pakai stream object, eksekusi via
shell) ada di `scratchpad/bedah code.md`, hasil akhirnya (IOC + mapping ATT&CK dari kode)
dirangkum di `scratchpad/artifact-code.md`. Script Python pendukung (statis, **tidak ada
eksekusi/request jaringan nyata**) ada di [`scripts/`](scripts/):
[`vbs-xor-decode.py`](scripts/vbs-xor-decode.py) (replikasi fungsi decode XOR `A9y`).

## Belum dikerjakan (lanjut di part 2)

- **EventID 3 lanjutan** — pivot ke C2 download (poin 3 di Temuan) udah kelar, yang
  belum: cari C2 callback lain setelah payload jalan (dari `121214.tmp`/`osk.exe`), dan
  konfirmasi/bantah dugaan process hollowing di `explorer.exe`.
- **Jalur masuk macro** — belum jelas gimana `Miranda_Tate_unveiled.dotm` sampai ke
  `D:\`. Belum ketemu sourcetype/log yang nunjukin vektor pengiriman awalnya (sempat
  dikira ada log SMTP, ternyata salah lihat) — masih perlu ditelusuri dari nol.

Begitu bagian-bagian di atas selesai, baru dirangkum ulang jadi satu writeup final di
`writeups/` pakai `writeups/TEMPLATE.md`.
