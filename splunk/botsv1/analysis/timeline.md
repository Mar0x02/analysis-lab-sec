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
| 2016-08-24 16:49:01 | 3872 / 2588 | `explorer.exe` (SysWOW64) | `"C:\Windows\SysWOW64\explorer.exe"` | T1055.012 (dugaan) | Payload panggil `explorer.exe` — **belum ada bukti kuat process hollowing**, cuma dugaan dari pola nama+urutan, perlu dikonfirmasi image/memory analysis |
| 2016-08-24 16:49:03 | 3904 & 1684 / 3872 | `AdapterTroubleshooter.exe` | `"C:\Windows\SysWOW64\QqJXZrBKCk72XzRgZs\AdapterTroubleshooter.exe"` | T1036.005 | Dua proses nama troubleshooting palsu, folder nama acak |
| 2016-08-24 16:49:03 | 3780 / 3904 | `osk.exe` | sama seperti di atas | T1036.005, T1036.009 | `osk.exe` muncul lagi dari `AdapterTroubleshooter.exe` — pola putus rantai parent-child buat ngaburin lineage |
| 2016-08-24 16:49:11 | 3588 / 3780 | `osk.exe` | sama seperti di atas | — | Re-spawn lagi |
| 2016-08-24 16:49:23 | 1100 / 3588 | `WMIC.exe` | `wmic.exe shadowcopy delete` | T1047, T1490 | Hapus shadow copy lewat WMI — ciri khas ransomware [[SS7]](#screenshot-bukti) |
| 2016-08-24 16:49:23 | 3508 / 3588 | `vssadmin.exe` | `vssadmin.exe delete shadows /all /quiet` | T1490 | Hapus shadow copy (cara kedua, redundan sama WMIC) |
| 2016-08-24 16:49:24 | 3872 / 3588 | `bcdedit.exe` | `/set {default} bootstatuspolicy ignoreallfailures` | T1490 | Paksa boot normal walau ada error |
| 2016-08-24 16:49:24 | 2020 / 3588 | `bcdedit.exe` | `/set {default} recoveryenabled no` | T1490 | Matikan Windows Recovery Environment |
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

## Belum dicek di part 1 ini

- **EventID 3 (network)** — pivot ke C2 udah selesai sebagian: konfirmasi primary C2 gagal
  (`solidaritedeproximite.org` → `37.187.37.150`, 404) dan fallback berhasil
  (`92.222.104.182`, 206 Partial Content) lewat `stream:http` + `suricata`. **Belum dicek:**
  C2 callback lain setelah payload jalan (dari `121214.tmp`/`osk.exe`), dan
  konfirmasi/bantah dugaan process hollowing di `explorer.exe` (16:49:01) — belum ada
  bukti network buat ini.
- **Jalur masuk file macro** — belum jelas gimana `Miranda_Tate_unveiled.dotm` sampai ke
  `D:\`. Belum ketemu sourcetype/log yang nunjukin vektor pengiriman awalnya (sempat
  dikira ada log SMTP, ternyata salah lihat) — masih perlu ditelusuri dari nol.
