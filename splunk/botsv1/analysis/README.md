# Analysis Part 1 — EventID 1, `WAYNECORPINC\bob.smith`

Status: **selesai, sudah dirangkum jadi writeup final** di
[`writeups/botsv1-cerber-ransomware-bobsmith.md`](../../../writeups/botsv1-cerber-ransomware-bobsmith.md).
Folder ini tetap disimpan sebagai catatan kerja mentah (query lengkap, semua
screenshot, deobfuscation payload VBS) — writeup final meringkas versi yang
public-shareable. Sumber paling mentah ada di `scratchpad/`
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

1. `WINWORD.EXE` buka macro template `D:\Miranda_Tate_unveiled.dotm` (T1137.001,
   T1204.002 — delivery vector inconclusive, lihat bagian "Initial Access" di bawah)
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
   `AdapterTroubleshooter.exe` (SHA256 `9c971704f26c030424cd5719882df104c11219f38084c7683ba18fa9b36bfab2`
   — dicek VirusTotal **0/60, tag `known-distributor`/`trusted`**, genuine Microsoft
   Windows Adapter Troubleshooter) — biner **benign** ini direplikasi ke
   `C:\Windows\SysWOW64\QqJXZrBKCk72XzRgZs\` sebagai preparation sebelum tindakan Cerber,
   dan begitu dieksekusi dia me-load `d3d9.dll` yang ditanam di folder yang sama
   (`Signed=false`), beda sama semua DLL lain yang dia-load yang `Signed=true, Microsoft
   Windows` — pola **DLL Side-Loading (T1574.002)**: biner legit dipakai sebagai wadah
   buat load DLL jahat, dikonfirmasi lewat Sysmon EventCode=7 (ImageLoaded).
   `AdapterTroubleshooter.exe` lalu spawn ulang `osk.exe` — dikonfirmasi
   SHA256 + IMPHASH identik sama instance `osk.exe` sebelumnya, jadi ini file yang sama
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

## Initial Access (jalur masuk macro)

Metodologi: cari sourcetype traffic eksternal di jam-jam mendekati eksekusi macro
(`16:43:12`), lalu cross-check tiap kandidat IP mencurigakan satu-satu.

1. **`fgt_traffic`** (Fortigate traffic log, host `192.168.250.100`) di sekitar jam
   eksekusi — 3 IP outlier ketemu: `64.4.54.254` (8/10, 2 minggu sebelum eksekusi),
   `199.117.103.168` (7 menit sebelum eksekusi), `92.222.104.182` (5 menit **setelah**
   eksekusi).
2. `64.4.54.254` — dicek `stream:tcp`: SSL cert `CN=*.vortex-win.data.microsoft.com`,
   issuer Microsoft Secure Server CA 2011. VirusTotal: 0/92, AS8075 Microsoft
   Corporation. **Telemetry Windows biasa, bukan delivery.**
3. `199.117.103.168` — dicek `stream:http`: semua request `/pki/crl/products/*.crl`
   (Certificate Revocation List check, standar validasi sertifikat Windows/Office).
   **Bukan delivery.**
4. `92.222.104.182` — ini fallback C2 yang udah dikonfirmasi di poin 3 (Temuan) di atas,
   tapi traffic-nya terjadi **5 menit setelah** macro dibuka, bukan sebelumnya —
   **bukan vektor pengiriman file**, cuma download payload stage 2.
5. **Parent chain `WINWORD.EXE`**: `EventCode 4688` (Security log) konfirmasi
   `WINWORD.EXE` dibuka dengan Creator Process ID `0xda8` (PID 3496) = `explorer.exe`,
   dan `explorer.exe` (PID 3496) itu sendiri di-spawn dari `userinit.exe` — ini chain
   **logon normal Windows** (terjadi di setiap interactive logon), **bukan** dibuka
   langsung dari `OUTLOOK.EXE`. Kalau attachment dibuka langsung dari Outlook,
   biasanya parent `WINWORD.EXE` adalah `OUTLOOK.EXE`, bukan `explorer.exe`.
6. **`stream:smb`** untuk file `.dotm`/`.docm`/`.doc` — cuma ketemu 6 event, semua jam
   `17:06` (23 menit **setelah** macro dieksekusi, bukan sebelumnya), nama file generik
   (`897384.doc`, dst — bukan `Miranda_Tate_unveiled.dotm`), dan arahnya ke host lain
   (`192.168.250.20`), bukan menerima file masuk. **Bukan jalur delivery.**
7. **Gap telemetry** — EventID yang seharusnya langsung nangkep momen file masuk adalah
   Sysmon EventID 11 (FileCreate) atau EventID 15 (FileCreateStreamHash, nangkep Zone.Identifier/
   MOTW buat file hasil download browser atau attachment email). **Dua-duanya gak ada**
   di `sourcetype=XmlWinEventLog` pada dataset ini. Alternatifnya, `EventCode=4663`
   (Security, object access) ada, tapi cuma 53 event dan semua dimulai jam `17:00`
   tanggal `2016-08-24` — jauh **setelah** eksekusi macro (`16:43:12`), jadi noise
   post-eksekusi, bukan bukti jalur masuk file.

**Kesimpulan:** gak ada bukti network (HTTP/HTTPS/SMB) maupun email (gak ada sourcetype
SMTP di dataset) yang nunjukin jalur masuk `Miranda_Tate_unveiled.dotm` ke `D:\`.
Delivery vector **inconclusive** — paling masuk akal lewat media removable/USB atau
transfer fisik lain yang gak ketangkep sourcetype yang tersedia di dataset ini, tapi
ini dugaan, bukan dikonfirmasi lewat log device/USB (gak ada EventID yang relevan).
Ini juga konsisten dengan gap telemetry di poin 7: EventID yang dibutuhkan buat
konfirmasi (Sysmon 11/15) gak tersedia sama sekali di dataset.
Teknik yang dipetakan: **T1204.002 (User Execution: Malicious File)** — berlaku
apapun delivery vector-nya, karena user yang eksekusi langsung filenya.

Detail query + screenshot di `timeline.md` bagian "Investigasi Initial Access".

## Status part 2

Semua item udah selesai: EventID 3 lanjutan (C2 download + checkin pasca-eksekusi),
dugaan process hollowing `explorer.exe` (ternyata break process tree, bukan hollowing),
dan jalur masuk macro (inconclusive, lihat di atas). Siap dirangkum jadi writeup final
di `writeups/` pakai `writeups/TEMPLATE.md`.
