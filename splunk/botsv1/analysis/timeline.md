# Timeline Serangan — EventID 1 (Process Creation), `WAYNECORPINC\bob.smith`

Dibangun dari `scratchpad/Mapping User 1.md` (raw process creation events) + `scratchpad/timeline.md`
(mapping ATT&CK awal). Scope: `index=botsv1 sourcetype=XmlWinEventLog EventID=1 User="WAYNECORPINC\\bob.smith"`,
host korban: mesin yang dipakai bob.smith (WAYNECORPINC domain).

Dua event di awal (file Word kebuka, splwow64 spawn) dan tiga event pertengahan (buka PDF, iexplore)
ditandai **False Positive** — aktivitas normal yang kebetulan nempel waktunya, bukan bagian dari
rantai serangan. Ditinggal di tabel biar jelas kenapa di-exclude, bukan dihapus diam-diam.

| Waktu | PID / PPID | Image | Command Line (ringkas) | Teknik ATT&CK | Catatan |
|---|---|---|---|---|---|
| 2016-08-24 16:43:12 | 3756 / 3496 | `WINWORD.EXE` | `/n /f "D:\Miranda_Tate_unveiled.dotm"` | T1137.001 — Office Template Macros | Entry point: buka file `.dotm` (macro-enabled template) [[SS1]](#screenshot-bukti) |
| 2016-08-24 16:43:21 | 3884 / 3756 | `cmd.exe` (SysWOW64) | `set "GSI=%APPDATA%\%RANDOM%.vbs" && (for %i in (...junk array...)) do @echo %~i>"!GSI!" && start "" "!GSI!"` | T1059.003, T1027.016, T1497.003 | Macro Word spawn cmd → tulis ulang array string (junk code) jadi file `.vbs` di `%APPDATA%`. Dari deobfuscation (`scratchpad/artifact-code.md`): VBS ini juga punya sandbox evasion — loop dummy 93.961.822 iterasi (`AylniN`) + `MA(270)` (sleep ~270 detik) sebelum lanjut ke langkah download. [[SS2]](#screenshot-bukti) |
| 2016-08-24 16:43:21 | 3968 / 3884 | `wscript.exe` | `"C:\Windows\System32\WScript.exe" "...\AppData\Roaming\20429.vbs"` | T1059.005 | Eksekusi dropper VBS yang baru ditulis [[SS3]](#screenshot-bukti) |
| ~~2016-08-24 16:43:27~~ | ~~1420 / 3756~~ | ~~`splwow64.exe`~~ | ~~`splwow64.exe 8192`~~ | — | **False Positive** — proxy print spooler 32-bit, normal dipanggil WINWORD saat dokumen dibuka |
| 2016-08-24 16:43:21–16:48:12 (gap ~5 menit) | — | `wscript.exe` (VBS jalan) | — | T1497.003 | Gap waktu ini diisi sleep evasion (`MA(270)`) sebelum lanjut ke langkah download. |
| 2016-08-24 16:48:12 | 3968 / 3884 | `wscript.exe` | `GET /mhtr.jpg` → `solidaritedeproximite.org` (resolve `37.187.37.150:80`) | T1071.001 | **Primary C2 gagal** — respons `404 Not Found`. Dikonfirmasi lewat `stream:http` dan `suricata` (lihat "Investigasi EventID 3" di bawah) [[SS16]](#screenshot-bukti) [[SS18]](#screenshot-bukti) |
| 2016-08-24 16:48:13–14 | 3968 / 3884 | `wscript.exe` | `GET /mhtr.jpg` → `92.222.104.182:80` (fallback, hardcoded IP) | T1071.001, T1105, T1027 | **Fallback berhasil** — respons `206 Partial Content`, `Content-Type: image/jpeg`, header `Range: bytes=9673-` (cocok sama offset payload exe di dalam polyglot JPEG, hasil bedah kode). Konfirmasi langsung logic fallback 2-endpoint di fungsi `Yq` (`scratchpad/bedah code.md`) [[SS13]](#screenshot-bukti) [[SS19]](#screenshot-bukti) |
| 2016-08-24 16:48:21 | 1476 / 3968 | `cmd.exe` (SysWOW64) | `/C START "" "...\AppData\Roaming\121214.tmp"` | T1059.003 | VBS dropper selesai download, jalanin payload lewat `cmd /C START` [[SS4]](#screenshot-bukti) |
| 2016-08-24 16:48:21 | 2948 / 1476 | `121214.tmp` | `"...\AppData\Roaming\121214.tmp"` | T1036.005 | Payload utama. SHA256 `37397f8d...f262b`, VT **55/69** (lihat [[SS6]](#screenshot-bukti)), family Cerber / Fimal / Cbpk (ransomware + dropper) [[SS5]](#screenshot-bukti) |
| 2016-08-24 16:48:29 | 3828 / 2948 | `121214.tmp` | `"...\AppData\Roaming\121214.tmp"` | — | Proses re-spawn dirinya sendiri (stage 2) |
| 2016-08-24 16:48:41 | 1280 / 3828 | `cmd.exe` (SysWOW64) | `taskkill /t /f /im "121214.tmp" & ping -n 1 127.0.0.1 & del "...121214.tmp"` | T1070.004 | Bunuh proses asli + hapus file `.tmp` — pola umum "jalan lalu hapus jejak" |
| 2016-08-24 16:48:41 | 3836 / 3828 | `osk.exe` | `"...\AppData\Roaming\{35ACA89F-933F-6A5D-2776-A3589FB99832}\osk.exe"` | T1036.005 | Payload pindah nama jadi `osk.exe` (meniru Accessibility On-Screen Keyboard) di folder GUID random |
| 2016-08-24 16:48:50 | 2588 / 3836 | `osk.exe` | sama seperti di atas | — | Re-spawn dirinya sendiri |
| 2016-08-24 16:49:01 | 3872 / 2588 | `explorer.exe` (SysWOW64) | `"C:\Windows\SysWOW64\explorer.exe"` | T1055 (dugaan, bukan hollowing terkonfirmasi) | Payload panggil `explorer.exe` sebagai parent short-lived (hidup ~21 detik). Lihat "Investigasi process hollowing (dugaan) `explorer.exe`" |
| 2016-08-24 16:49:03 | 3904 & 1684 / 3872 | `AdapterTroubleshooter.exe` | `"C:\Windows\SysWOW64\QqJXZrBKCk72XzRgZs\AdapterTroubleshooter.exe"` | T1036.005, T1574.002 | Dua proses nama troubleshooting palsu, folder nama acak, child dari `explorer.exe` selagi masih hidup. Load `d3d9.dll` unsigned dari folder yang sama (EventCode=7) — DLL Side-Loading |
| 2016-08-24 16:49:03 | 3780 / 3904 | `osk.exe` | sama seperti di atas | T1036.005, T1036.009 | `osk.exe` muncul lagi dari `AdapterTroubleshooter.exe` — **hash SHA256+IMPHASH identik** sama instance `osk.exe` PID 3836 sebelumnya (file sama, bukan payload baru). Pola ini putus rantai parent-child lewat `explorer.exe` buat ngaburin lineage asli |
| 2016-08-24 16:49:11 | 3588 / 3780 | `osk.exe` | sama seperti di atas | — | Re-spawn lagi |
| 2016-08-24 16:49:22 | 3872 | `explorer.exe` (SysWOW64) | **EventID 5 (Process Terminate)** | T1055 (dugaan) | `explorer.exe` mati ~21 detik setelah dibuat — terlalu singkat buat shell desktop normal, konsisten sama "dipakai sesaat lalu dibuang" |
| 2016-08-24 16:49:23 | 2588 | `osk.exe` | **EventID 5 (Process Terminate)** | — | Parent (`osk.exe` yang manggil `explorer.exe`) ikut mati 1 detik setelahnya |
| 2016-08-24 16:49:23 | 1100 / 3588 | `WMIC.exe` | `wmic.exe shadowcopy delete` | T1047, T1490 | Hapus shadow copy lewat WMI — ciri khas ransomware [[SS7]](#screenshot-bukti) |
| 2016-08-24 16:49:23 | 3508 / 3588 | `vssadmin.exe` | `vssadmin.exe delete shadows /all /quiet` | T1490 | Hapus shadow copy (cara kedua, redundan sama WMIC) |
| 2016-08-24 16:49:24 | 3872 / 3588 | `bcdedit.exe` | `/set {default} bootstatuspolicy ignoreallfailures` | T1490 | Paksa boot normal walau ada error |
| 2016-08-24 16:49:24 | 2020 / 3588 | `bcdedit.exe` | `/set {default} recoveryenabled no` | T1490 | Matikan Windows Recovery Environment |
| 2016-08-24 16:49:23 | `osk.exe` | — | `SetValue`/`DeleteKey` di `...\Internet Settings\ZoneMap\{autodetect,intranetname,proxybypass,...}` | T1112 | Hapus exclusion proxy/intranet zone — bikin traffic keluar `osk.exe` nggak kena filter proxy. Lihat "Investigasi C2 checkin pasca-eksekusi" |
| 2016-08-24 16:49:27 – 17:15:31 | `osk.exe` (PID 3588) | — | UDP ke ratusan IP di `85.93.0.0/16`, port `6892` — 48.197 event | T1095 | **C2 checkin Cerber pasca-eksekusi.** Dikonfirmasi 3 sumber independen: EventID 3 (`DestinationIp`/`DestinationPort`), Fortigate `fgt_utm` (`app="Cerber.Botnet"`, `apprisk=critical`), Suricata (`ETPRO TROJAN Ransomware/Cerber Checkin 2`, `action=allowed`). Traffic berhenti 2 detik setelah `osk.exe` di-`taskkill` (baris di bawah), menguatkan atribusi ke proses ini |
| ~~2016-08-24 16:56:47–54~~ | — | ~~`rundll32.exe`, `iexplore.exe`~~ | ~~buka PDF `013366.pdf`, lanjut IE~~ | — | **False Positif** — bob.smith buka file PDF kerjaan sendiri, bukan bagian rantai ransomware |
| 2016-08-24 17:15:11 | 1936 / 3588 | `notepad.exe` | `NOTEPAD.EXE "...\Desktop\# DECRYPT MY FILES #.txt"` | T1491.001 | Ransom note ditampilkan ke user [[SS8]](#screenshot-bukti) |
| 2016-08-24 17:15:12 | 4324 / 3588 | `wscript.exe` | `WScript.exe "...\Desktop\# DECRYPT MY FILES #.vbs"` | T1491.001 | Versi VBS dari ransom note, sama isinya |
| 2016-08-24 17:15:29 | 5016 / 3588 | `cmd.exe` | `taskkill /t /f /im "osk.exe" & ping -n 1 127.0.0.1 & del "...osk.exe"` | T1070.004 | Bunuh proses `osk.exe` + hapus file — pembersihan jejak final |
| ~~2016-08-24 18:17:31+~~ | ~~4404/5024, dst~~ | ~~`csc.exe`, `cvtres.exe`~~ | ~~compile dari `sdiagnhost.exe -Embedding`~~ | — | **False Positive** — walau jalan dari folder `tmp` dengan nama yang keliatan kayak pola masquerade, parent command line-nya jelas (Windows Troubleshooting Platform, compile C# di tempat), dan `osk.exe` udah di-kill sebelum blok ini muncul — gak ada keterkaitan sama rantai malware |
| ~~2016-08-24 18:17:33–35~~ | ~~—~~ | ~~`PING.EXE`, `w32tm.exe`~~ | ~~ping/`w32tm` ke `we9041srv.waynecorpinc.local`~~ | — | **False Positive** — bagian dari diagnostic run `sdiagnhost` yang sama di atas, bukan C2 callback |

## IOC yang terkumpul dari EventID 1

- **Hash payload:** `SHA256 37397F8D8E4B3731749094D7B7CD2CF56CACB12DD69E0131F07DD78DFF6F262B` — VirusTotal **55/69**, nama file `chkdsk.exe`, family Cerber / Fimal / Cbpk. Catatan: VT "Code insights" (AI) bilang ini "NSIS installer standar tanpa tanda weaponization" — **kontradiksi** sama tag behavior-nya sendiri (`self-delete`, `long-sleeps`, `persistence`, `executes-dropped-file`) dan Sigma rule yang match ("Delete shadow copy via WMIC", severity Critical). Jangan percaya mentah-mentah ringkasan AI-nya, behavior tag + Sigma match lebih reliable di sini.
- **File macro:** `D:\Miranda_Tate_unveiled.dotm`
- **Dropper VBS:** `%APPDATA%\20429.vbs`
- **Payload stage 1 (nama acak):** `%APPDATA%\121214.tmp`
- **Payload stage 2 (masquerade):** `%APPDATA%\{35ACA89F-933F-6A5D-2776-A3589FB99832}\osk.exe`
- **Folder masquerade:** `C:\Windows\SysWOW64\QqJXZrBKCk72XzRgZs\` (nama acak, isi `AdapterTroubleshooter.exe`)
- **Ransom note:** `Desktop\# DECRYPT MY FILES #.txt` dan `.vbs`
- **URL download payload (dari deobfuscation VBS, dikonfirmasi EventID 3 + `stream:http` + `suricata`):**
  `hxxp[://]solidaritedeproximite[.]org/mhtr[.]jpg` — primary, resolve ke `37.187.37.150`,
  **404 (gagal)** — dan `hxxp[://]92[.]222[.]104[.]182/mhtr[.]jpg` — fallback, **206 Partial
  Content (berhasil)**, `Range: bytes=9673-`, `Content-Type: image/jpeg`. Polyglot JPEG,
  payload exe asli ada di offset 9673 di dalam file jpg.
- **Path masquerade lain dari kode (belum dicocokin ke process tree):** `C:\Users\<user>\AppData\Roaming\3434`
- **C2 checkin pasca-eksekusi:** UDP port `6892` ke range `85.93.0.0/16` (contoh:
  `85.93.3.244`–`85.93.3.251`, `85.93.20.224`), 48.197 event, 16:49:27–17:15:31.
  Fortigate app-ctrl: `app="Cerber.Botnet"`. Suricata: `ETPRO TROJAN Ransomware/Cerber
  Checkin 2` (sid 2816763), `action=allowed`.
- **Registry ZoneMap dihapus/diubah oleh `osk.exe` (16:49:23):** kunci
  `HKU\<SID>\...\Internet Settings\ZoneMap\autodetect` (SetValue),
  `HKLM\...\ZoneMap\intranetname` dan `...\ZoneMap\proxybypass` (DeleteKey), dkk —
  detail lengkap di `scratchpad/Registry-Ransomware.json` (83 event).
- **Hash `osk.exe` konsisten di seluruh re-eksekusi:** SHA256
  `...4D7B7CD2CF56CACB12DD69E0131F07DD78DFF6F262B`, IMPHASH
  `E160EF8E55BB9D162DA4E266AFD9EEF3` — sama persis antara PID 3836 (sebelum
  `explorer.exe`) dan PID 3780 (setelah `AdapterTroubleshooter.exe`). Konfirmasi file
  yang sama melanjutkan chain, bukan payload stage baru.

## Screenshot bukti

Dua langkah di bawah (SS2/SS3 dan SS5/SS6) punya 2 screenshot — satu tampilan tabel/overview,
satu tampilan event detail/sumber lain — ditinggal dua-duanya karena saling melengkapi, bukan
duplikat sia-sia.

**[SS1] WINWORD.EXE buka macro template (16:43:12)**
![WINWORD buka macro dotm](../assets/botsv1-eventid1-winword-open-macro-dotm.png)

**[SS2] `cmd.exe` nulis dropper VBS yang di-obfuscate (16:43:21)** — tabel overview + event detail:
![cmd.exe tulis vbs obfuscated - tabel](../assets/botsv1-eventid1-cmd-write-obfuscated-vbs-table.png)
![cmd.exe tulis vbs obfuscated - detail](../assets/botsv1-eventid1-cmd-write-obfuscated-vbs-detail.png)

**[SS3] `wscript.exe` eksekusi `20429.vbs` (16:43:21)**
![wscript eksekusi dropper vbs](../assets/botsv1-eventid1-wscript-execute-dropper-vbs.png)

**[SS4] `cmd.exe /C START` jalanin `121214.tmp` (16:48:21)**
![cmd start 121214.tmp](../assets/botsv1-eventid1-cmd-start-121214-tmp-table.png)

**[SS5] Eksekusi payload `121214.tmp`, PID 2948 (16:48:21)** — dua screenshot event detail,
beda bagian field (parent chain, lalu XML+hash):
![121214.tmp eksekusi - detail 1](../assets/botsv1-eventid1-121214-tmp-execution-detail-1.png)
![121214.tmp eksekusi - detail 2 hash](../assets/botsv1-eventid1-121214-tmp-execution-detail-2-hash.png)

**[SS6] VirusTotal untuk hash `37397f8d...f262b`**
![VirusTotal chkdsk.exe](../assets/botsv1-virustotal-37397f8d-chkdsk.png)

**[SS7] `wmic`/`vssadmin` hapus shadow copy + `bcdedit` matikan recovery (16:49:23–24)**
![shadow copy dan bcdedit](../assets/botsv1-eventid1-shadowcopy-bcdedit-table.png)

**[SS8] Semua child process `osk.exe` (PID 3588): shadow copy, ransom note, cleanup** — query
`ParentProcessId=3588`, dua screenshot (lanjutan scroll, baris command line terakhir kepotong di
screenshot pertama):
![anak proses osk.exe - 1](../assets/botsv1-eventid1-osk-children-ransomnote-cleanup-1.png)
![anak proses osk.exe - 2](../assets/botsv1-eventid1-osk-children-ransomnote-cleanup-2.png)

### Investigasi EventID 3 (network pivot ke C2)

Metodologi: mulai dari semua traffic `EventID=3` milik `bob.smith`, filter buang noise
(koneksi localhost `127.0.0.1` dan subnet kantor `85.93.x.x` — awalnya dikira jalur proxy
client, ternyata noise juga). Hasilnya ketemu 2 IP dengan count rendah (outlier) yang
mencurigakan: `37.187.37.150` dan `92.222.104.182`. Dikonfirmasi keduanya dikontak oleh
proses yang sama (`wscript.exe`, PID 3968 — proses yang eksekusi `20429.vbs`), lalu
ditelusuri lebih dalam lewat `stream:http` dan `suricata` buat lihat isi request/response-nya.

**[SS9] Query awal EventID 3, semua destination milik `bob.smith`**
![EventID 3 semua destination](../assets/botsv1-eventid3-bobsmith-all-destinations-raw.png)

**[SS10] Stats count by DestinationIp — masih ada noise `85.93.x.x`**
![stats destination ip noisy](../assets/botsv1-eventid3-bobsmith-stats-destip-noisy-85-93.png)

**[SS11] Setelah filter buang `85.93.*` dan localhost**
![stats destination ip filtered](../assets/botsv1-eventid3-bobsmith-stats-destip-filtered-top.png)

**[SS12] Scroll ke bawah — 2 IP count=1 yang mencurigakan: `37.187.37.150` dan `92.222.104.182`**
![stats destination ip filtered scrolled](../assets/botsv1-eventid3-bobsmith-stats-destip-filtered-scrolled.png)

**[SS13] Konfirmasi `wscript.exe` kontak fallback IP `92.222.104.182`**
![wscript ke fallback ip](../assets/botsv1-eventid3-wscript-to-fallback-ip-92-222-104-182.png)

**[SS14] Filter by `ProcessId=3968` — 3 koneksi: ke `92.222.104.182`, ke `37.187.37.150`, dan localhost (noise)**
![wscript pid 3968 ke kedua c2](../assets/botsv1-eventid3-wscript-pid3968-both-c2-ips.png)

**[SS15] `stream:http` — cari request `.jpg` dari IP `bob.smith`, ketemu 3 event**
![streamhttp jpg request](../assets/botsv1-streamhttp-jpg-request-search-result.png)

**[SS16] Detail request ke primary C2 `solidaritedeproximite.org` — header `Range: bytes=9673-`**
![streamhttp request master](../assets/botsv1-streamhttp-master-c2-request-range9673.png)

**[SS17] Response dari primary C2 — `404 Not Found`, `dest_ip 37.187.37.150`**
![streamhttp 404 master](../assets/botsv1-streamhttp-master-c2-404-response.png)

**[SS18] `suricata` eve.json konfirmasi primary C2 (`37.187.37.150`) — `404 Not Found`**
![suricata master 404](../assets/botsv1-suricata-master-c2-404.png)

**[SS19] `suricata` eve.json konfirmasi fallback C2 (`92.222.104.182`) — `206 Partial Content`, `image/jpeg`**
![suricata fallback 206](../assets/botsv1-suricata-fallback-c2-206-success.png)

### Investigasi C2 checkin pasca-eksekusi

Pivot dari dugaan awal: prefix `85.93.x.x` yang di part 1 dibuang sebagai "noise subnet
kantor" ternyata adalah C2 checkin `osk.exe` pasca-eksekusi, bukan proxy client. Ketemu
pas re-cek `EventID=3` tanpa filter buang prefix itu — `ProcessId` yang connect ternyata
`osk.exe`, bukan proses proxy/browser.

Query EventID 3, filter per PID `osk.exe`:
```
index="botsv1" sourcetype=XmlWinEventLog EventID=3 ProcessId=3588
| table _time, Image, User, DestinationIp, DestinationPort
| sort by _time asc
```
→ 48.197 event, `85.93.3.251` → `85.93.3.244` → dst (port 6892), mulai `16:49:27`.

**[SS20] EventID 3 — `osk.exe` ke range `85.93.3.x:6892`**
![eventid3 osk ke 85.93.x](../assets/botsv1-eventid3-osk-c2-checkin-85-93-range.png)

Silang-cek Fortigate app-control buat salah satu IP di range yang sama (`85.93.20.224`):
```
index="botsv1" sourcetype=fgt_utm srcip="192.168.250.100" dstip="85.93.20.224"
```
→ `app="Cerber.Botnet"`, `apprisk=critical`.

**[SS21] Fortigate `fgt_utm` — `app="Cerber.Botnet"`**
![fgt_utm cerber botnet](../assets/botsv1-fgtutm-cerber-botnet-app-ctrl.png)

Silang-cek ketiga, Suricata untuk seluruh `85.93.0.0/16`:
```
index="botsv1" sourcetype=suricata | where like(dest_ip, "%85.93%")
```
→ `signature: ETPRO TROJAN Ransomware/Cerber Checkin 2` (sid 2816763), `action=allowed`.

**[SS22] Suricata — signature Cerber Checkin, `action=allowed`**
![suricata cerber checkin](../assets/botsv1-suricata-cerber-checkin-signature.png)

Korelasi waktu: traffic ini berakhir `17:15:31`, yaitu **2 detik setelah** command
`taskkill /t /f /im "osk.exe"` jalan (`17:15:29`, baris tabel di atas) — flood berhenti
begitu proses yang mengirimnya dibunuh, menguatkan atribusi langsung ke `osk.exe`
(bukan proses lain yang kebetulan sewaktu).

Registry (`scratchpad/Registry-Ransomware.json`): `osk.exe` juga `SetValue`/`DeleteKey`
beberapa key `Internet Settings\ZoneMap` 4 detik sebelum traffic ini mulai (`16:49:23`) —
menghapus pengecualian proxy/intranet zone, kemungkinan supaya traffic keluarnya nggak
kefilter oleh proxy settings yang ada.

> Catatan MITRE: signature Suricata nyebut "**Checkin**", bukan flood/DoS — jadi di sini
> dipetakan sebagai C2 (T1095, non-HTTP/raw UDP) + T1112 (registry), **bukan** T1498
> (Network DoS). Pola broadcast ke banyak IP sequential dalam satu /16 ini kemungkinan
> teknik resilience Cerber (checkin ke banyak IP biar nggak gampang diblokir), bukan
> niat DoS ke pihak lain.

### Investigasi process hollowing (dugaan) `explorer.exe`

Pivot: cek `EventID=1` (create) + `EventID=5` (terminate) buat PID `osk.exe` (2588) dan
`explorer.exe` (3872) yang dia panggil, biar keliatan kapan masing-masing proses mati.

```
index="botsv1" sourcetype="XmlWinEventLog" (EventCode=1 OR EventCode=5)
| where ProcessId=2588 OR ProcessId=3872
| table _time, EventCode, ProcessId, Image, ParentImage, ParentProcessId
| sort _time
```

**[SS23] EventID 1+5 — create & terminate `explorer.exe` (3872) dan `osk.exe` (2588)**
![eventid1 5 explorer osk terminate](../assets/botsv1-eventid1and5-explorer-osk-terminate.png)

Hasil: `explorer.exe` (3872) dibuat `16:49:01`, **terminate `16:49:22`** (~21 detik
hidup) — terlalu singkat buat proses shell desktop normal. 1 detik setelahnya,
`osk.exe` (2588, parent yang manggil `explorer.exe`) **juga terminate** (`16:49:23`).
Catatan: PID `3872` di-reuse Windows 3x total di dataset ini (noise `cmd.exe`/`w3wp.exe`
tanggal lain, lalu `explorer.exe`, lalu `bcdedit.exe` jam `16:49:24`) — bukan 1 proses
yang sama, cuma kebetulan nomor PID dipakai ulang.

Pivot kedua: bandingkan hash `osk.exe` sebelum (`PID 3836`, sebelum `explorer.exe`
muncul) dan sesudah (`PID 3780`, child dari `AdapterTroubleshooter.exe`):

```
index="botsv1" sourcetype=XmlWinEventLog User="WAYNECORPINC\bob.smith" EventID=1
(ProcessId=3836 OR ProcessId=3780)
| table _time, Hashes, ProcessID, ProcessId, ParentProcessId, EventID, Image,
  CommandLine, ParentImage, ParentCommandLine
```

**[SS24] Hash `osk.exe` identik — PID 3836 vs PID 3780**
![osk hash imphash match](../assets/botsv1-eventid1-osk-hash-imphash-match.png)

Hasil: SHA256 dan IMPHASH **identik** di kedua PID — file yang sama, bukan payload
stage baru.

Pivot ketiga: cross-check hash `AdapterTroubleshooter.exe` sendiri ke VirusTotal.

**[SS24b] VirusTotal `9c971704...6bfab2` — `AdapterTroubleshooter.exe` benign, 0/60**
![virustotal adaptertroubleshooter benign](../assets/botsv1-virustotal-9c971704-adaptertroubleshooter-benign.png)

Hasil: SHA256 `9c971704f26c030424cd5719882df104c11219f38084c7683ba18fa9b36bfab2` — VT
**0/60 detection**, "File distributed by Microsoft and Computernewb.com", tag
`known-distributor`/`trusted`. Code insight: genuine Microsoft Windows Adapter
Troubleshooter, gak ada malicious behavior di decompiled code-nya. Jadi biner ini
**bukan payload jahat** — murni biner legit yang dimanfaatin sebagai wadah.

Pivot keempat: kalau biner-nya sendiri bersih, berarti kecurigaan pindah ke apa yang
dia load. Cek `EventCode=7` (Sysmon ImageLoaded) buat `AdapterTroubleshooter.exe`,
lihat DLL apa aja yang dia load dan status sign-nya.

```
index="botsv1" sourcetype="XmlWinEventLog" EventCode=7
| where Image LIKE "%AdapterTroubleshooter.exe%"
| table _time, Image, ImageLoaded, Signed, Signature
| sort _time
```

**[SS24c] EventCode 7 — `AdapterTroubleshooter.exe` load `d3d9.dll` unsigned**
![adaptertroubleshooter d3d9 sideload](../assets/botsv1-eventcode7-adaptertroubleshooter-d3d9-sideload.png)

Hasil: 29 event ImageLoaded buat `AdapterTroubleshooter.exe`. Hampir semua DLL
(`apphelp.dll`, `mctf.dll`, `imm32.dll`, `cryptbase.dll`, dst) `Signed=true, Signature=
Microsoft Windows` — normal. Tapi satu baris beda: `d3d9.dll`, di-load dari folder yang
sama persis (`C:\Windows\SysWOW64\QqJXZrBKCk72XzRgZs\`), **`Signed=false`** — gak ada
signature sama sekali. Ini DLL planted, bukan DLL sistem asli (`d3d9.dll` resmi ada di
`C:\Windows\System32\` atau `SysWOW64` langsung, bukan di folder GUID-random hasil
masquerade).

**Kesimpulan:** gak ada bukti process hollowing beneran (gak ada EventID 8/10 atau
memory operation lain di dataset ini yang nunjukin code injection ke `explorer.exe`).
Yang kebukti: `explorer.exe` dipakai **short-lived** (~21 detik) buat jadi parent
`AdapterTroubleshooter.exe` (biner **benign**, VT 0/60, genuine Microsoft) — biner ini
direplikasi ke folder masquerade sebagai preparation sebelum tindakan Cerber, dan
begitu dieksekusi dia me-load `d3d9.dll` yang ditanam di folder yang sama (unsigned)
alih-alih DLL sistem asli — pola **DLL Side-Loading (T1574.002)**: biner legit
dipakai sebagai wadah, dikonfirmasi lewat VT (SS24b) + EventCode=7 (SS24c) di atas.
`AdapterTroubleshooter.exe` lalu spawn ulang `osk.exe` (file sama, hash match) — abis
itu baik `explorer.exe` maupun `osk.exe` pemanggilnya langsung di-terminate. Ini pola
**break process tree** (T1036.009): nyisipin proses yang keliatan legit (`explorer.exe`)
di tengah lineage biar rantai parent-child aslinya (payload → payload) putus dan lebih
susah ditelusuri analis. Dipetakan sebagai T1055 (dugaan dari pola behavior) +
T1036.005 + T1036.009 + **T1574.002** (DLL Side-Loading, dikonfirmasi lewat
EventCode=7), **bukan** T1055.012 (Process Hollowing) yang butuh bukti memory
injection langsung.

### Investigasi Initial Access (jalur masuk macro)

Pivot awal: `EventCode 4688` (Windows Security log, bukan Sysmon) buat konfirmasi
ulang detail proses `WINWORD.EXE` buka macro, termasuk field `Creator Process ID`.

**[SS25] EventCode 4688 — `WINWORD.EXE` buka `D:\Miranda_Tate_unveiled.dotm`**
![eventcode4688 winword](../assets/botsv1-eventid4688-winword-security-process-creation.png)

`Creator Process ID: 0xda8` = PID **3496**. Dicek lebih lanjut: PID 3496 itu
`explorer.exe`, dan parent-nya `userinit.exe` (PID 3372) — chain logon normal Windows,
bukan `OUTLOOK.EXE`.

**[SS26] EventID 1 — `explorer.exe` (3496) parent-nya `userinit.exe`, bukan Outlook**
![explorer parent userinit](../assets/botsv1-eventid1-explorer-parent-userinit-normal-logon.png)

Pivot kedua: `fgt_traffic` (Fortigate) buat host `192.168.250.100` di sekitar jam
eksekusi (`16:43:12`), cari IP eksternal yang gak biasa.

**[SS27] `fgt_traffic` — semua destination, 3 IP outlier ditandai**
![fgttraffic destinations](../assets/botsv1-fgttraffic-destinations-page9-raw.png)
![fgttraffic suspect ips](../assets/botsv1-fgttraffic-suspect-ips-near-macro-exec.png)

| Waktu | Dest IP | Sent/Recv byte | Status |
|---|---|---|---|
| 2016-08-10 22:27:47 | `64.4.54.254` | 11973/5237 | Microsoft telemetry (lihat SS28) |
| 2016-08-24 16:36:31 | `199.117.103.168` | 2018/1583 | Microsoft CRL check (lihat SS29) |
| 2016-08-24 16:48:26 | `92.222.104.182` | 5501/246441 | Fallback C2 (sudah dikonfirmasi) — tapi 5 menit **setelah** eksekusi, bukan delivery |

**[SS28] `stream:tcp` untuk `64.4.54.254` — SSL cert `*.vortex-win.data.microsoft.com`, VirusTotal 0/92**
![streamtcp 64.4.54.254](../assets/botsv1-streamtcp-64-4-54-254-ssl-cert-microsoft.png)
![virustotal 64.4.54.254](../assets/botsv1-virustotal-64-4-54-254-microsoft-clean.png)

**[SS29] `stream:http` untuk `199.117.103.168` — semua request `/pki/crl/products/*.crl`**
![streamhttp 199.117.103.168](../assets/botsv1-streamhttp-199-117-103-168-crl-microsoft.png)

Pivot ketiga: `stream:smb` buat file `.dotm`/`.docm`/`.doc`, cek apa file masuk lewat
network share.

```
index="botsv1" sourcetype="stream:smb"
| where like(filename, "%.dotm") OR like(filename, "%.docm") OR like(filename, "%.doc")
| table _time, src_ip, dest_ip, filename, smb_command
| sort _time
```

**[SS30] `stream:smb` — 6 event, semua jam 17:06 (setelah eksekusi), file beda, arah beda**
![streamsmb doc files](../assets/botsv1-streamsmb-doc-files-unrelated-post-exec.png)

Hasil: 6 event, semua `17:06:0x` (23 menit **setelah** macro dieksekusi di `16:43:12`),
nama file generik (`897384.doc`, `833857.doc`, dst — bukan `Miranda_Tate_unveiled.dotm`),
dan arahnya `192.168.250.100 → 192.168.250.20` (host korban **mengirim/akses** ke host
lain, bukan menerima file masuk). **Tidak relevan** sama delivery macro.

Pivot keempat: cek gap telemetry — EventID mana yang seharusnya nangkep momen file
`.dotm` dibuat/masuk ke disk.

```
index="botsv1" sourcetype="XmlWinEventLog" (EventID=11 OR EventID=15)
```

Hasil: **nihil** — EventID 11 (FileCreate) dan EventID 15 (FileCreateStreamHash, yang
nangkep Zone.Identifier/MOTW buat file hasil download browser atau attachment email)
gak tersedia sama sekali di `sourcetype=XmlWinEventLog` pada dataset ini (Sysmon
konfigurasinya gak logging event ini).

```
index="botsv1" sourcetype="WinEventLog:Security" EventCode=4663
| table _time, Account_Name, Object_Name, Process_Name
| sort _time
```

Hasil: ada 53 event `EventCode=4663` (Security, object access), tapi semua mulai
`2016-08-24 17:00:xx` — 17 menit **setelah** macro dieksekusi (`16:43:12`) dan masih
dalam rentang waktu rantai ransomware (file encryption, dll). **Noise post-eksekusi,
bukan bukti jalur masuk file.**

**Kesimpulan:** ketiga kandidat IP dari `fgt_traffic` udah di-rule-out (2 Microsoft
legitimate, 1 fallback C2 yang terjadi setelah eksekusi). Parent chain `WINWORD.EXE`
nunjukin bukan dibuka langsung dari Outlook. `stream:smb` gak nunjukin file masuk lewat
network share. Gak ada sourcetype SMTP/email di dataset ini. EventID yang paling relevan
buat konfirmasi (Sysmon 11/15) gak ada, dan `EventCode=4663` yang ada cuma noise
post-eksekusi. **Delivery vector initial access inconclusive** — dugaan paling masuk akal
adalah removable media/USB atau transfer fisik lain, tapi gak ada log device/USB yang
bisa konfirmasi ini secara langsung.
Teknik yang dipetakan: **T1204.002 (User Execution: Malicious File)** — berlaku independen
dari delivery vector spesifiknya.

## Belum dicek di part 1 ini

Semua item kelar — lihat `README.md` bagian "Initial Access" dan "Investigasi process
hollowing (dugaan) `explorer.exe`" di atas.
