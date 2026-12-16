# Splunk BOTS v1 — Rantai Infeksi Ransomware Cerber pada `bob.smith` (WAYNECORPINC)

- **Lab:** [splunk/botsv1](../splunk/botsv1)
- **Dataset:** [github.com/splunk/botsv1](https://github.com/splunk/botsv1) (`botsv1-attack-only.tgz`)
- **Tool(s):** Splunk Enterprise + Splunk Add-on for Sysmon, Splunk Add-on for Microsoft Windows
- **ATT&CK technique(s):** T1137.001, T1204.002, T1059.003, T1027.016, T1497.003,
  T1059.005, T1071.001, T1105, T1027, T1008, T1036.005, T1070.004, T1055, T1036.009,
  T1574.002, T1047, T1490, T1112, T1095, T1491.001

## Scenario

Pada `2016-08-24`, host milik user `WAYNECORPINC\bob.smith` di lingkungan korporat
WayneCorp terinfeksi ransomware. Tugasnya: rekonstruksi rantai serangan lengkap dari
data log yang tersedia di `index=botsv1` — proses apa yang jalan, dari mana payload-nya
diunduh, apa yang terjadi setelah payload berjalan, dan — kalau datanya memungkinkan —
dari mana file awal masuk ke host korban.

Scope log yang tersedia: `XmlWinEventLog` (Sysmon, EventID 1/3/5), `stream:http`,
`stream:tcp`, `stream:smb`, `suricata` (eve.json), dan Fortigate (`fgt_traffic`,
`fgt_utm`). Tidak ada log SMTP/email di dataset ini.

## Investigation

### 1. Memilih user & proses

Breakdown `EventID=1` (process creation) by user menunjukkan `bob.smith` dengan 205
proses — jumlah yang masuk akal untuk ditelusuri manual dan ternyata memang
mengandung rantai infeksi lengkap:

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

![Breakdown User EventID 1](../splunk/botsv1/assets/botsv1-eventid1-user-breakdown.png)

### 2. Rantai eksekusi (process tree)

Menyusun seluruh `EventID=1` milik `bob.smith` berurutan waktu, lalu memvalidasi tiap
baris lewat command line, hash, dan VirusTotal (detail lengkap + command line penuh
ada di `splunk/botsv1/analysis/timeline.md`):

| Waktu | Image | Ringkasan |
|---|---|---|
| 16:43:12 | `WINWORD.EXE` | Buka `D:\Miranda_Tate_unveiled.dotm` (macro-enabled template) |
| 16:43:21 | `cmd.exe` | Macro nulis dropper VBS (`20429.vbs`) ke `%APPDATA%` lewat junk-code array obfuscation |
| 16:43:21 | `wscript.exe` | Jalankan `20429.vbs` |
| 16:43:21–16:48:12 | *(gap ~5 menit)* | Sandbox evasion: loop dummy 93.961.822 iterasi + sleep ~270 detik |
| 16:48:12 | `wscript.exe` | `GET /mhtr.jpg` → primary C2 `solidaritedeproximite.org` — **404, gagal** |
| 16:48:13–14 | `wscript.exe` | `GET /mhtr.jpg` → fallback `92.222.104.182` — **206 Partial Content, berhasil** |
| 16:48:21 | `121214.tmp` | Payload utama dijalankan (SHA256 `...f262b`, VT 55/69, Cerber/Fimal/Cbpk) |
| 16:48:41 | `osk.exe` | Payload rename diri, masquerade sebagai Accessibility On-Screen Keyboard |
| 16:49:01–16:49:23 | `explorer.exe` → `AdapterTroubleshooter.exe` → `osk.exe` | Break process tree (detail § 4) |
| 16:49:23–24 | `wmic`, `vssadmin`, `bcdedit` | Hapus shadow copy, matikan recovery mode |
| 16:49:23–17:15:31 | `osk.exe` | C2 checkin UDP pasca-eksekusi (detail § 3) |
| 17:15:11–12 | `notepad.exe`, `wscript.exe` | Tampilkan ransom note (`.txt` + `.vbs`) |
| 17:15:29 | `cmd.exe` | `taskkill osk.exe` + hapus file — cleanup final |

![WINWORD buka macro dotm](../splunk/botsv1/assets/botsv1-eventid1-winword-open-macro-dotm.png)
![wscript eksekusi dropper vbs](../splunk/botsv1/assets/botsv1-eventid1-wscript-execute-dropper-vbs.png)
![121214.tmp eksekusi - detail hash](../splunk/botsv1/assets/botsv1-eventid1-121214-tmp-execution-detail-2-hash.png)
![VirusTotal chkdsk.exe](../splunk/botsv1/assets/botsv1-virustotal-37397f8d-chkdsk.png)
![shadow copy dan bcdedit](../splunk/botsv1/assets/botsv1-eventid1-shadowcopy-bcdedit-table.png)

### 3. Pivot jaringan — download payload & C2 checkin pasca-eksekusi

**Download payload (saat infeksi):** filter `EventID=3` milik `bob.smith`, buang noise
(`127.0.0.1`, subnet kantor `85.93.x.x`), ketemu 2 IP outlier count-rendah yang
dikontak proses `wscript.exe` (PID 3968) — dikonfirmasi silang lewat `stream:http` dan
`suricata`:

```
index=botsv1 sourcetype=XmlWinEventLog EventID=3 User="WAYNECORPINC\bob.smith"
| stats count by DestinationIp
```

- `37.187.37.150` (`solidaritedeproximite.org`) — `404 Not Found` (primary, gagal)
- `92.222.104.182` — `206 Partial Content`, `image/jpeg`, `Range: bytes=9673-` (fallback,
  berhasil; payload exe ada di offset 9673 dalam polyglot JPEG)

![streamhttp 404 master](../splunk/botsv1/assets/botsv1-streamhttp-master-c2-404-response.png)
![suricata fallback 206](../splunk/botsv1/assets/botsv1-suricata-fallback-c2-206-success.png)

**C2 checkin pasca-eksekusi (temuan baru, bukan di part download):** prefix `85.93.x.x`
yang tadinya dibuang sebagai noise subnet kantor ternyata adalah beacon UDP `osk.exe`
ke ratusan IP di `85.93.0.0/16:6892` — 48.197 event, `16:49:27`–`17:15:31`:

```
index="botsv1" sourcetype=XmlWinEventLog EventID=3 ProcessId=3588
| table _time, Image, User, DestinationIp, DestinationPort
| sort by _time asc
```

Dikonfirmasi 3 sumber independen:

```
index="botsv1" sourcetype=fgt_utm srcip="192.168.250.100" dstip="85.93.20.224"
```
→ `app="Cerber.Botnet"`, `apprisk=critical`

```
index="botsv1" sourcetype=suricata | where like(dest_ip, "%85.93%")
```
→ `signature: ETPRO TROJAN Ransomware/Cerber Checkin 2` (sid 2816763), `action=allowed`

![eventid3 osk ke 85.93.x](../splunk/botsv1/assets/botsv1-eventid3-osk-c2-checkin-85-93-range.png)
![fgt_utm cerber botnet](../splunk/botsv1/assets/botsv1-fgtutm-cerber-botnet-app-ctrl.png)
![suricata cerber checkin](../splunk/botsv1/assets/botsv1-suricata-cerber-checkin-signature.png)

Traffic ini berhenti **2 detik** setelah `osk.exe` di-`taskkill` (`17:15:29`→`17:15:31`),
menguatkan atribusi langsung ke proses tersebut. Registry (`SetValue`/`DeleteKey` di
`Internet Settings\ZoneMap\{autodetect,intranetname,proxybypass}`) diubah `osk.exe` 4
detik sebelum beacon ini mulai — kemungkinan supaya traffic keluarnya tidak kena filter
proxy/intranet-zone.

> Pola broadcast ke ratusan IP sequential dalam satu `/16` ini kemungkinan teknik
> resilience Cerber (checkin tersebar biar susah diblokir semua), bukan niat Network
> DoS — signature Suricata-nya sendiri bilang "Checkin", bukan flood.

### 4. Dugaan process hollowing `explorer.exe` — diverifikasi, ternyata break process tree + DLL side-loading

`osk.exe` sempat spawn `explorer.exe` (16:49:01), yang kemudian jadi parent
`AdapterTroubleshooter.exe`, yang lalu spawn ulang `osk.exe`. Pola nama (`explorer.exe`
dipanggil dari AppData, bukan System32) sempat dicurigai sebagai process hollowing.

Verifikasi lewat `EventID=1` + `EventID=5` (create & terminate):

```
index="botsv1" sourcetype="XmlWinEventLog" (EventCode=1 OR EventCode=5)
| where ProcessId=2588 OR ProcessId=3872
| table _time, EventCode, ProcessId, Image, ParentImage, ParentProcessId
| sort _time
```

![eventid1 5 explorer osk terminate](../splunk/botsv1/assets/botsv1-eventid1and5-explorer-osk-terminate.png)

Hasil: `explorer.exe` (PID 3872) hidup cuma **~21 detik** (`16:49:01`→`16:49:22`),
lalu `osk.exe` pemanggilnya (PID 2588) ikut terminate 1 detik kemudian. Cross-check
hash `osk.exe` sebelum (PID 3836) vs sesudah (PID 3780) instance `explorer.exe`:

```
index="botsv1" sourcetype=XmlWinEventLog User="WAYNECORPINC\bob.smith" EventID=1
(ProcessId=3836 OR ProcessId=3780)
| table _time, Hashes, ProcessID, ProcessId, ParentProcessId, EventID, Image,
  CommandLine, ParentImage, ParentCommandLine
```

![osk hash imphash match](../splunk/botsv1/assets/botsv1-eventid1-osk-hash-imphash-match.png)

SHA256 dan IMPHASH **identik** — file yang sama, bukan payload stage baru.

Cek tambahan: cross-check hash `AdapterTroubleshooter.exe` (SHA256
`9c971704f26c030424cd5719882df104c11219f38084c7683ba18fa9b36bfab2`) ke VirusTotal.

![virustotal adaptertroubleshooter benign](../splunk/botsv1/assets/botsv1-virustotal-9c971704-adaptertroubleshooter-benign.png)

Hasil: **0/60 detection**, "File distributed by Microsoft and Computernewb.com", tag
`known-distributor`/`trusted` — genuine Microsoft Windows Adapter Troubleshooter,
biner **benign**, bukan payload jahat.

Kalau biner-nya sendiri bersih, kecurigaan pindah ke apa yang dia load.
`AdapterTroubleshooter.exe` ini direplikasi ke folder masquerade
(`C:\Windows\SysWOW64\QqJXZrBKCk72XzRgZs\`) sebagai preparation sebelum tindakan
Cerber. DLL apa aja yang dia load (`EventCode=7`, Sysmon ImageLoaded):

```
index="botsv1" sourcetype="XmlWinEventLog" EventCode=7
| where Image LIKE "%AdapterTroubleshooter.exe%"
| table _time, Image, ImageLoaded, Signed, Signature
| sort _time
```

![adaptertroubleshooter d3d9 sideload](../splunk/botsv1/assets/botsv1-eventcode7-adaptertroubleshooter-d3d9-sideload.png)

Dari 29 DLL yang di-load, hampir semua `Signed=true, Signature=Microsoft Windows` —
normal. Satu baris beda: `d3d9.dll`, di-load dari folder masquerade yang sama,
**`Signed=false`** — DLL planted, bukan DLL sistem asli (`d3d9.dll` resmi ada di
`System32`/`SysWOW64` langsung, bukan di folder GUID-random). Ini pola **DLL
Side-Loading (T1574.002)**.

**Kesimpulan: bukan process hollowing** (tidak ada bukti memory injection — EventID
8/10 — di dataset ini), melainkan dua teknik lain yang terbukti: **break process tree**
(T1036.009) — `explorer.exe` disisipkan short-lived di tengah lineage supaya rantai
parent-child asli (payload → payload) terputus dan lebih sulit ditelusuri analis — dan
**DLL side-loading** (T1574.002) — `AdapterTroubleshooter.exe` (biner benign, VT
terkonfirmasi 0/60) dipakai sebagai wadah legit buat load `d3d9.dll` yang ditanam,
sebelum spawn ulang `osk.exe`.

### 5. Initial access — jalur masuk macro

Tidak ada sourcetype SMTP di dataset ini, jadi dicoba 3 pivot berbeda:

**a. Traffic eksternal di sekitar jam eksekusi** (`fgt_traffic`, host
`192.168.250.100`) — 3 IP outlier:

| Waktu | Dest IP | Hasil cek |
|---|---|---|
| 08-10 22:27:47 | `64.4.54.254` | `stream:tcp` SSL cert `*.vortex-win.data.microsoft.com`, VT 0/92 — **telemetry Windows** |
| 08-24 16:36:31 | `199.117.103.168` | `stream:http` semua `/pki/crl/products/*.crl` — **Certificate Revocation List check** |
| 08-24 16:48:26 | `92.222.104.182` | Fallback C2 yang sudah dikonfirmasi — tapi **5 menit setelah** eksekusi, bukan delivery |

![fgttraffic suspect ips](../splunk/botsv1/assets/botsv1-fgttraffic-suspect-ips-near-macro-exec.png)
![streamtcp 64.4.54.254](../splunk/botsv1/assets/botsv1-streamtcp-64-4-54-254-ssl-cert-microsoft.png)

Ketiganya ruled out sebagai vektor pengiriman.

**b. Parent chain `WINWORD.EXE`** — `EventCode 4688` (Security log) konfirmasi
Creator Process ID `0xda8` = PID 3496 = `explorer.exe`, yang di-spawn dari
`userinit.exe` — chain logon normal Windows, **bukan** `OUTLOOK.EXE` (yang biasanya
jadi parent kalau attachment dibuka langsung dari email).

![eventcode4688 winword](../splunk/botsv1/assets/botsv1-eventid4688-winword-security-process-creation.png)
![explorer parent userinit](../splunk/botsv1/assets/botsv1-eventid1-explorer-parent-userinit-normal-logon.png)

**c. `stream:smb`** untuk file `.dotm`/`.docm`/`.doc` — cuma 6 event, semua jam
`17:06` (23 menit **setelah** eksekusi), nama file generik (`897384.doc`, dst — bukan
`Miranda_Tate_unveiled.dotm`), dan arahnya `192.168.250.100 → 192.168.250.20`
(mengirim ke host lain, bukan menerima file masuk) — tidak relevan.

```
index="botsv1" sourcetype="stream:smb"
| where like(filename, "%.dotm") OR like(filename, "%.docm") OR like(filename, "%.doc")
| table _time, src_ip, dest_ip, filename, smb_command
```

![streamsmb doc files](../splunk/botsv1/assets/botsv1-streamsmb-doc-files-unrelated-post-exec.png)

**d. Gap telemetry** — EventID yang idealnya nangkep momen file `.dotm` masuk ke disk
adalah Sysmon EventID 11 (FileCreate) atau EventID 15 (FileCreateStreamHash, nangkep
Zone.Identifier/MOTW untuk file hasil download browser/email). Keduanya **tidak ada**
di `sourcetype=XmlWinEventLog` pada dataset ini. Alternatifnya, `EventCode=4663`
(Security, object access) ada (53 event), tapi semua mulai `17:00` — 17 menit setelah
macro dieksekusi (`16:43:12`), jadi noise dari fase ransomware, bukan bukti delivery.

**Kesimpulan:** delivery vector **inconclusive**. Semua jalur network (HTTP/HTTPS/SMB)
dan email ter-rule-out dari data yang tersedia; EventID yang paling relevan buat
konfirmasi (Sysmon 11/15) tidak tersedia di dataset. Dugaan paling masuk akal adalah
removable media (USB) atau transfer fisik lain, tapi tidak ada log device/USB untuk
mengonfirmasi ini secara langsung. Teknik yang tetap bisa dipetakan terlepas dari
vektor spesifiknya: **T1204.002 (User Execution: Malicious File)**.

## Findings

**IOC:**
- File macro: `D:\Miranda_Tate_unveiled.dotm`
- Dropper VBS: `%APPDATA%\20429.vbs`
- Payload stage 1: `%APPDATA%\121214.tmp` — SHA256 `37397F8D8E4B3731749094D7B7CD2CF56CACB12DD69E0131F07DD78DFF6F262B` (VT 55/69, Cerber/Fimal/Cbpk)
- Payload stage 2 (masquerade): `%APPDATA%\{35ACA89F-933F-6A5D-2776-A3589FB99832}\osk.exe` — hash sama persis, IMPHASH `E160EF8E55BB9D162DA4E266AFD9EEF3`
- Folder masquerade: `C:\Windows\SysWOW64\QqJXZrBKCk72XzRgZs\` (berisi `AdapterTroubleshooter.exe` — biner benign, SHA256 `9c971704f26c030424cd5719882df104c11219f38084c7683ba18fa9b36bfab2`, VT 0/60 — + planted `d3d9.dll` unsigned)
- Ransom note: `Desktop\# DECRYPT MY FILES #.{txt,vbs}`
- C2 download: `solidaritedeproximite.org` (`37.187.37.150`, primary, 404) → `92.222.104.182` (fallback, berhasil)
- C2 checkin pasca-eksekusi: `85.93.0.0/16:6892/udp` (ratusan IP, 48.197 event)

**Behaviors kunci:**
- Fallback C2 2-endpoint hardcoded di dalam VBS dropper (resilience)
- Payload polyglot JPEG — exe disembunyikan di offset byte tertentu di dalam file `.jpg`
- Sandbox evasion: dummy loop + sleep ~270 detik sebelum C2 call pertama
- Break process tree lewat `explorer.exe` short-lived (~21 detik) untuk mengaburkan lineage proses
- Registry ZoneMap diubah untuk bypass proxy filtering sebelum C2 checkin
- Self-deletion konsisten di tiap stage (`taskkill` + `del` setelah tiap proses selesai)

**Yang di-rule-out secara eksplisit (false positive/red herring):**
- `splwow64.exe` saat WINWORD dibuka — print spooler proxy, normal
- `sdiagnhost.exe`/`csc.exe`/`w32tm.exe` (18:17) — Windows Troubleshooting Platform legit, `osk.exe` sudah mati sebelumnya
- 3 IP kandidat initial access (`64.4.54.254`, `199.117.103.168`) — Microsoft telemetry/CRL
- T1498 (Network DoS) untuk C2 checkin — signature Suricata bilang "Checkin", bukan flood
- T1055.012 (Process Hollowing) untuk `explorer.exe` — tidak ada bukti memory injection, yang terbukti adalah break process tree (T1036.009)

## Detection takeaway

- **Sysmon EventID 1** `ParentImage=WINWORD.EXE` (atau EXCEL/POWERPNT) dengan
  `Image=cmd.exe` atau `wscript.exe`/`cscript.exe` — Office spawn script interpreter
  adalah sinyal reliable untuk macro-dropper, jarang ada alasan legit.
- **Sysmon EventID 3** dari proses non-browser/non-updater (`osk.exe`, atau proses apa
  pun di `%APPDATA%`) ke banyak destination IP berbeda dalam waktu singkat, port
  non-standar (bukan 80/443) — pola beacon/checkin, bukan traffic user biasa. Sigma
  rule arahnya: "process network connection count > N distinct dest_ip dalam < 1 menit,
  image path di luar `Program Files`/`Windows`".
- **Suricata/IDS** signature `ETPRO TROJAN Ransomware/*` dengan `action=allowed` perlu
  alert tersendiri yang lebih tinggi — "allowed" berarti IDS mendeteksi tapi tidak
  memblokir, celah yang gampang kelewat kalau cuma monitor action=blocked.
  Fortigate app-control (`app="*.Botnet"`) juga sinyal independen yang bagus buat
  korelasi (tidak bergantung cuma pada 1 produk).
  **Reality check**: di dataset ini keduanya memang mendeteksi (`action=allowed`),
  menunjukkan kenapa korelasi IDS + app-control + endpoint tetap perlu — satu produk
  saja tidak cukup untuk memblokir.
- **`explorer.exe` (atau proses sistem legit lain) dengan `ParentImage` di luar
  `userinit.exe`/`winlogon.exe`** (yaitu dipanggil dari payload, bukan dari logon flow
  normal) dan lifetime pendek (create→terminate < 1 menit) — indikator break process
  tree / masquerade, layak jadi Sigma rule tersendiri karena polanya spesifik dan jarang
  false-positive.
- **Shadow copy deletion** (`vssadmin delete shadows`, `wmic shadowcopy delete`)
  dibarengi `bcdedit recoveryenabled no` dalam window waktu pendek — kombinasi ini
  nyaris selalu ransomware, signal paling reliable di seluruh chain ini.
- **Logging gap**: dataset ini tidak punya Sysmon EventID 11 (FileCreate)/15
  (FileCreateStreamHash) — tanpa keduanya, initial-access/delivery vector untuk file
  dari luar (download browser, attachment email, USB) nyaris mustahil dikonfirmasi
  langsung; `EventCode=4663` (Security object access) saja tidak cukup granular untuk
  menggantikan peran ini. Rekomendasi: pastikan Sysmon config (mis. `sysmon-config`
  dari SwiftOnSecurity) meng-enable EventID 11/15 di endpoint produksi.

## References

- Dataset: [github.com/splunk/botsv1](https://github.com/splunk/botsv1)
- VirusTotal: [`37397f8d...f262b`](https://www.virustotal.com/gui/file/37397f8d8e4b3731749094d7b7cd2cf56cacb12dd69e0131f07dd78dff6f262b) (chkdsk.exe, Cerber/Fimal/Cbpk, 55/69)
- MITRE ATT&CK: [T1137.001](https://attack.mitre.org/techniques/T1137/001/), [T1204.002](https://attack.mitre.org/techniques/T1204/002/), [T1071.001](https://attack.mitre.org/techniques/T1071/001/), [T1008](https://attack.mitre.org/techniques/T1008/), [T1036.009](https://attack.mitre.org/techniques/T1036/009/), [T1574.002](https://attack.mitre.org/techniques/T1574/002/), [T1490](https://attack.mitre.org/techniques/T1490/), [T1112](https://attack.mitre.org/techniques/T1112/), [T1095](https://attack.mitre.org/techniques/T1095/)
- Catatan kerja lengkap (semua query, 30 screenshot, deobfuscation payload VBS):
  [`splunk/botsv1/analysis/`](../splunk/botsv1/analysis/)
