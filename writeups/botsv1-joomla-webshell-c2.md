# Splunk BOTS v1 — Web Shell & C2 Reverse Shell via Joomla CMS (`we1149srv` / `192.168.250.70`)

- **Lab:** [splunk/botsv1](../splunk/botsv1)
- **Dataset:** [github.com/splunk/botsv1](https://github.com/splunk/botsv1) (`botsv1-attack-only.tgz`)
- **Tool(s):** Splunk Enterprise + Splunk Add-on for Microsoft Windows
- **ATT&CK technique(s):** T1110.001, T1505.003, T1059.003, T1036, T1571, T1105, T1071.001, T1001, T1573 (kandidat, lihat catatan)

## Scenario

Saat memverifikasi traffic IIS/Joomla di host `we1149srv` (`192.168.250.70`,
`index=botsv1`), ditemukan proses `IIS APPPOOL\joomla` membuat koneksi outbound ke
dua IP eksternal di port non-standar. Tugasnya: rekonstruksi apa yang terjadi di
server ini — bagaimana attacker masuk, apa yang di-drop, dan ke mana komunikasi
lanjutannya mengarah.

Scope log yang dipakai: `XmlWinEventLog` (Sysmon EventID 3 — network connection),
log web IIS (W3C — `cs_uri_stem`, `cs_User_Agent`, `cs_Referer`), Fortigate
(`fgt_traffic`, `fgt_utm`), `stream:http`/`stream:tcp` (Splunk Stream), dan
Suricata IDS (`eve.json` — `http`, `fileinfo`, `tls`, `alert`).

## Investigation

### 1. Titik awal — outbound connection dari proses `joomla` apppool

```
index=botsv1 sourcetype=XmlWinEventLog User="IIS APPPOOL\joomla" (DestinationPort != 3306)
| table _time, EventCode, EventID, User, SourceIp, SourcePort, DestinationIp, DestinationPort, DestinationPortName, DestinationHostname
```

(Port 3306/MySQL sengaja dibuang dari hasil karena itu traffic normal apppool ke
database lokal, bukan outbound ke internet.)

9 event tersisa, semua dari `SourceIp=192.168.250.70`, mengarah ke dua destinasi:

| DestinationIp | DestinationPort | Count | DestinationHostname |
|---|---|---|---|
| `23.22.63.114` | 1337 | 3 | `ec2-23-22-63-114.compute-1.amazonaws.com` |
| `108.161.187.134` | 80 | 6 | `http` |

Proses apppool web app **tidak ada alasan legit** untuk inisiasi koneksi outbound ke
port `1337` — itu kandidat IOC kuat sejak awal.

![XmlWinEventLog IIS APPPOOL joomla outbound 1337 & 80 dengan DestinationHostname](../splunk/botsv1/assets/botsv1-xmlwineventlog-joomla-apppool-outbound-1337-80-hostname.png)

> `108.161.187.134:80` dicek terpisah lewat `fgt_utm` (`dstip=108.161.187.134`):
> `hostname="update.joomla.org"`, URL yang diakses semuanya manifest resmi
> (`/jed/list.xml`, `/core/list.xml`, `/core/extensions/com_joomlaupdate.xml`,
> `/language/translationlist_3.xml`), `cat=52 "Information Technology"`. Ini
> perilaku bawaan **Joomla Update Component** — CMS ngecek update core/extension/
> bahasa secara otomatis — bukan bagian dari serangan. **Di-rule-out.**
>
> ![fgt_utm — 108.161.187.134 hostname update.joomla.org, cat Information Technology](../splunk/botsv1/assets/botsv1-fgtutm-108-161-187-134-update-joomla-org-benign.png)

### 2. Konfirmasi NAT — IP publik host ini

Di `fgt_traffic`, dicari event dengan `srcip=192.168.250.70` untuk tahu IP publik
hasil NAT-nya (bukan nebak):

```
index=botsv1 sourcetype=fgt_traffic srcip="192.168.250.70" dstip="23.22.63.114"
```

```
srcip=192.168.250.70 ... dstip=23.22.63.114 dstport=1337 ... trandisp=snat
transip=71.39.18.126 service="tcp/1337" appcat="unknown" applist="Honeypot-Access"
duration=240 sentbyte=318 rcvdbyte=212 ...
```

Confirmed: `192.168.250.70` ter-NAT (SNAT) ke IP publik **`71.39.18.126`**.

FortiGuard sendiri men-tag traffic ke `23.22.63.114` dengan `applist="Honeypot-Access"`
— konfirmasi independen bahwa destinasi ini memang sudah dikenali berasosiasi dengan
aktivitas C2/honeypot, terlepas dari fakta `23.22.63.114` di-hosting di AWS EC2
(reverse DNS `ec2-23-22-63-114.compute-1.amazonaws.com` — hosting di cloud provider
besar bukan indikator "legit", infrastruktur serangan murah dan sekali pakai memang
sering numpang di sana justru karena reputasi IP range-nya bersih).

### 3. Initial access — brute-force credential ke `administrator/index.php`

Cek log web IIS buat `23.22.63.114`:

```
index=botsv1 sourcetype=iis clientip="23.22.63.114"
| table _time, cs_method, cs_uri_stem, sc_status, cs_User_Agent, cs_Referer
| sort _time
```

| Rentang waktu | URI | Request | User-Agent |
|---|---|---|---|
| `21:45:10` – `21:46:53` (103 detik) | `/joomla/administrator/index.php` | 1.236 request | **`Python-urllib/2.7`** (konsisten di semua request) |

~12 request/detik dengan satu User-Agent yang sama persis di semua request — pola
tool otomatis, jelas bukan browsing manusia. Log IIS W3C di atas cuma metadata
(method/URI/status), gak nyimpen isi body request — jadi awalnya sempat disangka
"exploit tool generik, bukan brute-force credential biasa".

Isi body POST asli baru kebuka lewat export `sourcetype=stream:http`
(`src_content`), dan ternyata membantah dugaan itu:

```
username=admin&task=login&option=com_login&passwd=rock
username=admin&task=login&option=com_login&passwd=arthur
username=admin&task=login&option=com_login&passwd=monkey
username=admin&task=login&option=com_login&passwd=letmein
... (412 password unik, semua terhadap username=admin tetap)
```

**412 password berbeda** dicoba satu-satu terhadap `username=admin` yang tetap —
ini pola dictionary/wordlist credential brute-force klasik (password umum:
`baseball`, `abc123`, `qwerty`, `monkey`, dst). Salah satu yang dicoba bahkan
literally `passwd=batman` — cocok banget sama hostname asli server ini,
`imreallynotbatman.com` (dikonfirmasi lewat header `Location` di
[writeup Acunetix](botsv1-acunetix-vulnscan-40-80-148-42.md)).

Dicek silang ke `sourcetype=suricata` (`event_type=http`, `src_ip=23.22.63.114`):
jumlah event HTTP ke `administrator/index.php` persis **1.236** — sama persis
sama angka dari log IIS maupun `stream:http`. Tiga sourcetype independen
(IIS, Stream, Suricata) sepakat di angka yang sama, jadi count-nya solid.

Momen "berhasil login"-nya sendiri **tidak ada di capture ini**. Semua 412
respons balik ke halaman login yang ukurannya identik (5.885 byte) — gak ada
satupun yang nunjukin halaman dashboard admin. Setelah percobaan terakhir jam
`21:46:51`, traffic dari IP ini langsung **kosong total selama ~8,5 menit** —
baru muncul lagi jam `21:55:22`, dan saat itu dia **udah langsung pakai**
`agent.php`:

```
21:46:51  GET administrator/index.php  (halaman login, 5.885 byte — masih gagal)
          ... gap ~8,5 menit, nihil traffic ...
21:55:22  GET agent.php  (webshell langsung dipakai)
```

Jadi secara log: gak ada bukti request mana yang berhasil, bahkan gak ada bukti
sesi admin yang berhasil login itu sendiri (kemungkinan terjadi di jeda yang
gak ke-capture) — yang kebukti cuma dua ujungnya: brute-force 412 password, lalu
tahu-tahu webshell sudah aktif. Keberhasilannya cuma bisa disimpulkan **tidak
langsung** dari kemunculan `agent.php` itu sendiri.

Ini mengoreksi kesimpulan awal: bukan "exploit tool generik", tapi
**T1110.001 (Brute Force: Password Guessing)** — wordlist credential brute-force
yang dieksekusi otomatis lewat script (makanya rate-nya tinggi dan UA-nya
konsisten di semua 1.236 percobaan).

> Gap telemetry: tidak ditemukan event Sysmon `EventID=11` (FileCreate) untuk file
> `agent.php` di rentang `21:46:53`–`21:55:22` (antara exploit selesai dan akses
> pertama ke webshell). Mekanisme persis bagaimana file itu di-drop ke disk **tidak
> bisa dipastikan dari data yang tersedia** — kemungkinan FileCreate logging untuk
> proses IIS worker tidak di-enable di konfigurasi Sysmon dataset ini.

### 4. Web shell — `/joomla/agent.php`

```
index=botsv1 sourcetype=iis clientip="23.22.63.114" cs_uri_stem="*agent.php*"
| table _time, cs_method, cs_uri_stem, sc_status, cs_User_Agent, cs_Referer
| sort _time
```

194 request **GET**, `21:55:22` – `22:21:34` (~26 menit), dengan **183 kombinasi
User-Agent + Referer berbeda** di tiap request (browser lawas disimulasikan acak:
Firefox/Opera/Chrome versi random, referer palsu dari hasil pencarian Google/redirect
situs lain). Ini bukan sesi browsing organik — ini **T1036 (Masquerading)**: traffic
webshell disamarkan supaya tidak konsisten/mudah dikenali lewat satu signature
UA/Referer di log.

![Log IIS raw — request agent.php dengan User-Agent & Referer acak tiap request](../splunk/botsv1/assets/botsv1-iis-agentphp-random-ua-referer-raw.png)

Dicek silang lagi ke `sourcetype=suricata` (`event_type=http`, URL `agent.php`):
persis **194 event** juga — konsisten sama log IIS. Tapi ada satu detail baru:
`http.hostname` di semua 194 request ini bukan domain `imreallynotbatman.com`,
melainkan **IP NAT publiknya langsung, `71.39.18.126`**. Jadi begitu webshell
aktif, attacker switch dari akses pakai domain (fase brute-force) ke akses
pakai raw IP (fase operasi webshell) — detail kecil, tapi konsisten sama
"semakin disamarkan semakin ke tahap lanjut".

`agent.php` dicatat sebagai **T1505.003 (Server Software Component: Web Shell)**.

Isi respons webshell (`dest_content` di `stream:http`) juga sekarang kebaca, dan
memang terenkripsi/encoded — bukan command/output polos:

```
<34819d7b>S6g7MTlkN2M=</34819d7b>
<34819d7b>S6hrYblkdOeH+KRltAZ65+/IiuUtWWlMM36LNw8=</34819d7b>
```

Setiap respons dibungkus tag hex acak (`<34819d7b>...</34819d7b>`, konsisten
sepanjang sesi) berisi blob yang kelihatan seperti base64 — tapi hasil decode-nya
tetap binary gak terbaca, jadi ada layer cipher tambahan di atas base64, bukan
base64 polos. Belum dicoba memecahkan skema/kunci enkripsi persisnya, tapi
keberadaan obfuscation-nya sendiri sekarang **terverifikasi langsung dari isi
traffic** — sebelumnya ini cuma dugaan tanpa bukti (lihat gap telemetry versi
sebelumnya). Dicatat sebagai **T1001 (Data Obfuscation)**.

### 5. Eksekusi command & provenance `3791.exe` (`WinEventLog` EventCode 4688)

Gap telemetry sebelumnya nyebut Sysmon EventID 11 (FileCreate) gak ke-enable.
Ternyata **process creation auditing (EventCode `4688`)** di `sourcetype=WinEventLog`
(bukan `XmlWinEventLog`/Sysmon) justru ke-capture lengkap:

```
index=botsv1 sourcetype=WinEventLog host=we1149srv EventCode=4688
| table _time, EventCode, New_Process_Name, Creator_Process_Name, Process_Command_Line, Account_Name
| sort _time
```

![WinEventLog EventCode 4688 — cmd.exe via webshell, 3791.exe, recon commands](../splunk/botsv1/assets/botsv1-wineventlog-4688-agentphp-cmdexe-3791exe-recon.png)

Tiga temuan penting dari sini:

1. **Konfirmasi langsung `agent.php` eksekusi command OS**, bukan cuma webshell
   HTTP murni:

   ```
   21:55:24  cmd.exe /c "dir 2>&1"       account: joomla
   21:55:26  cmd.exe /c "ls 2>&1"        account: joomla
   21:55:33  cmd.exe /c "ifconfig 2>&1"  account: joomla
   ```

   `account=joomla` cocok sama identity `IIS APPPOOL\joomla`. Command-nya
   campur gaya Windows (`dir`) dan Linux (`ls`, `ifconfig`) — attacker lagi
   fingerprint OS target. Dicatat sebagai **T1059.003 (Command and Scripting
   Interpreter: Windows Command Shell)**.

2. **Provenance `3791.exe` akhirnya ketemu** — gap terbesar di versi
   sebelumnya:

   ```
   21:56:18  New_Process_Name: C:\inetpub\wwwroot\joomla\3791.exe
   21:56:18  cmd.exe /c "3791.exe 2>&1"   account: joomla
   ```

   File `3791.exe` — nama file-nya literally sama dengan port reverse shell
   yang ditemukan di `fgt_traffic` — ada di folder **yang sama persis** dengan
   `agent.php` (`C:\inetpub\wwwroot\joomla\`), dan dieksekusi lewat `cmd.exe`
   yang dipanggil dari webshell (`account=joomla`), cuma 54 detik setelah
   command recon pertama. Mekanisme persis bagaimana file ini **ditulis ke
   disk** tetap gak kebukti langsung (masih gak ada event FileCreate), tapi
   sekarang kebukti jelas **siapa yang mengeksekusinya dan dari mana** —
   lewat `agent.php`.

3. **Command recon lanjutan, tapi di bawah account berbeda:**

   ```
   21:58:28  net  view /domain       account: IUSR
   21:58:30  whoami                  account: IUSR
   21:58:37  net1/net share          account: IUSR
   21:58:50  find / "\\"             account: IUSR
   21:58:50  net1/net session        account: IUSR
   ```

   Command-command ini (`net view /domain` — T1087.002, `whoami` — T1033,
   `net share`/`net session` — T1135/T1049) jalan di bawah **`IUSR`**, bukan
   `joomla` lagi — konsisten sama dugaan ini berjalan **dari dalam proses
   `3791.exe`** (yang start sebagai `IUSR`), bukan lewat polling HTTP
   `agent.php`. Waktunya (`21:58:xx`) juga **~26 menit lebih awal** dari sesi
   network `3791` yang resmi tercatat di `fgt_traffic` (`22:22:03`) — artinya
   `3791.exe` sudah aktif dan menjalankan command jauh sebelum koneksi
   keluarnya kelihatan di firewall. Ini mengoreksi framing "hand-off" di
   bagian berikutnya: bukan "webshell berhenti, baru reverse shell mulai",
   tapi `3791.exe` sudah jalan paralel sejak awal — cuma momen network
   session-nya yang baru kelihatan di firewall belakangan.

4. **Dua channel jalan paralel, bukan berurutan.** Query `4688` yang sama
   diperpanjang sampai `22:21:xx` nunjukin pola yang lebih jelas:

   ```
   22:11:06  ping    http://prankglassinebracket.jumpingcrab.com:   account: IUSR
   22:11:23  nslookup http://prankglassinebracket.jumpingcrab.      account: IUSR
   22:11:30  nslookup prankglassinebracket.jumpingcrab.com          account: IUSR
   22:13:26  cmd.exe /c "dir 2>&1"                                  account: joomla
   22:15:52  cmd.exe /c "dir 2>&1"                                  account: joomla
   22:16:27  php-cgi.exe                                            account: joomla
   22:16:47  cmd.exe /c "dir 2>&1"                                  account: joomla
   22:17:17  help                                                   account: IUSR
   22:17:22  tasklist                                               account: IUSR
   22:19:14  cmd.exe /c "dir 2>&1"                                  account: joomla
   22:19:22  cmd.exe /c "dir 2>&1"                                  account: joomla
   22:19:48  cmd.exe /c "dir 2>&1"                                  account: joomla
   22:20:10  cmd.exe /c "move ..\1.jpeg 2.jpeg 2>&1"                account: joomla
   22:20:13  cmd.exe /c "dir 2>&1"                                  account: joomla
   22:20:33  cmd.exe /c "move 2.jpeg imnotbatman.jpg 2>&1"          account: joomla
   ```

   Dua channel ini kelihatan jalan **bersamaan**, bukan fase A-selesai-baru-fase-B:
   - **Channel `joomla`** (lewat `agent.php`): `dir` diulang-ulang tiap
     beberapa menit — pola polling/heartbeat operator lewat webshell — dan
     yang paling penting, **dua command `move`** yang nge-rename file hasil
     download (`/poisonivy-is-coming-for-you-batman.jpeg` yang ditemukan di
     Suricata, `22:19:10`-an) jadi `1.jpeg` → `2.jpeg` → akhirnya
     **`imnotbatman.jpg`**. Pola file masquerading ini sejalan sama T1036
     yang udah dicatat di bagian 4, dan nyindir hostname asli server
     (`imreallynotbatman.com`).
   - **Channel `IUSR`** (lewat `3791.exe`): `ping` dan `nslookup` ke domain
     C2 `prankglassinebracket.jumpingcrab.com` (`22:11:xx`) — konfirmasi
     konektivitas/DNS sebelum fetch payload — plus `tasklist`/`help`.

   Timing-nya pas: `ping`/`nslookup` ke domain C2 (`22:11:xx`) → payload
   104 KB di-download via HTTP port `1337` (`22:19:10`-an, Suricata) →
   file-nya langsung di-rename dua kali (`22:20:10`, `22:20:33`) jadi
   `imnotbatman.jpg`. Attacker kemungkinan gantian pakai dua channel ini
   (webshell buat file ops, reverse shell buat network recon) di jendela
   waktu yang sama.

   ![WinEventLog 4688 — ping/nslookup ke domain C2](../splunk/botsv1/assets/botsv1-wineventlog-4688-ping-nslookup-c2-domain.png)
   ![WinEventLog 4688 — move/rename payload jadi imnotbatman.jpg](../splunk/botsv1/assets/botsv1-wineventlog-4688-move-rename-imnotbatman-jpg.png)

### 6. Hand-off ke reverse shell langsung (port non-standar)

```
index=botsv1 sourcetype=fgt_traffic srcip="192.168.250.70" dstip="23.22.63.114"
| table _time, dstport, service, duration, sentbyte, rcvdbyte, sentpkt, rcvdpkt
| sort _time
```

| `_time` | `dstport` | `duration` | `sentbyte` (OUT) | `rcvdbyte` (IN) |
|---|---|---|---|---|
| `22:10:21` | 1337 | 240s | 318 | 212 |
| `22:17:46` | 1337 | 240s | 318 | 212 |
| `22:19:12` | 1337 | 2s | 8.038 | 569.600 |
| `22:22:03` | **3791** | **1.545s (~25,75 menit)** | 112.524 | **1.336.289** |

Koneksi `3791` yang **resmi tercatat di firewall** mulai jam `22:22:03` — **29 detik
setelah** request HTTP terakhir ke `agent.php` (`22:21:34`). Awalnya ini dibaca sebagai
"hand-off" bersih: webshell berhenti, baru reverse shell mulai. Tapi dari temuan
`WinEventLog` EventCode 4688 (bagian 5), `3791.exe` ternyata **sudah dieksekusi jauh
lebih awal** (`21:56:18`, lewat `agent.php`) dan sudah menjalankan command recon
(`21:58:xx`) — jadi prosesnya **sudah jalan paralel ~26 menit** sebelum koneksi
network-nya kelihatan di `fgt_traffic`. Timeline yang lebih akurat: `3791.exe`
dieksekusi lewat webshell di awal sesi, bukan setelah webshell selesai — "hand-off"
yang kelihatan di sini cuma soal **kapan koneksi keluarnya baru ke-log**, bukan kapan
prosesnya baru mulai jalan.

Timeline ini tetap membuktikan `3791` **bukan** proses upload `agent.php` (webshell
sendiri sudah aktif sejak 26 menit sebelumnya). Dicatat sebagai **T1571 (Non-Standard
Port)** untuk kedua port (`1337`, `3791`).

Arah byte di sesi `3791` penting: `sentbyte` (keluar dari server, 110 KB) jauh lebih
kecil dari `rcvdbyte` (masuk ke server, **1,3 MB**). Data besar mengalir **masuk**,
bukan keluar — jadi ini **bukan exfiltrasi**. Lebih cocok dicatat sebagai
**T1105 (Ingress Tool Transfer)**: attacker mendorong data/payload besar ke server
lewat sesi ini.

![fgt_traffic raw event — NAT 192.168.250.70 ke 71.39.18.126, applist Honeypot-Access](../splunk/botsv1/assets/botsv1-fgttraffic-nat-we1149srv-71-39-18-126.png)

`fgt_traffic` cuma kasih total byte, gak kasih isi payload — jadi ditelusuri
lagi lewat `sourcetype=stream:tcp` buat sesi yang sama (`src_ip=23.22.63.114
src_port=3791`, `dest_ip=192.168.250.70`), siapa tahu ada konten mentahnya.
Sourcetype ini ternyata gak punya field payload (cuma metadata sesi — mirip
`fgt_traffic`), tapi ada satu field yang menarik:

```json
{
  "src_ip": "23.22.63.114", "src_port": 3791,
  "dest_ip": "192.168.250.70", "dest_port": 63394,
  "app": "ssl",
  "bytes_in": 8560, "bytes_out": 12436
}
```

Splunk Stream nge-tag traffic ini sebagai **`app="ssl"`** — artinya ada pola
byte yang mirip TLS handshake di sesi port non-standar `3791` ini. Tapi field
sertifikat (`ssl_subject`, `ssl_cert_md5`, dst) **kosong semua** di ketiga event
sesi ini — handshake-nya gak lengkap ke-parse. Total `bytes_in`+`bytes_out` di
tiga event `stream:tcp` ini juga cuma **~49 KB**, jauh di bawah **1,3 MB** yang
tercatat `fgt_traffic` — kemungkinan Stream cuma sempat nangkep bagian awal yang
"kelihatan TLS", lalu berhenti parse begitu dianggap encrypted/opaque, sedangkan
firewall tetap menghitung total byte tanpa peduli isinya.

Dua kemungkinan, **tidak bisa dipastikan mana yang benar** dari data yang ada:
1. Reverse shell ini beneran dibungkus TLS asli, tapi sertifikatnya gak
   sempat ke-capture penuh.
2. Tool C2-nya sengaja ngirim byte yang mirip TLS `ClientHello` di awal buat
   menyamar dari traffic classifier/DPI — bukan handshake TLS beneran.

Kalau benar ada lapisan TLS/SSL-like, ini nambah satu dimensi lagi di atas
`T1571`: bukan cuma port non-standar, tapi kemungkinan **T1573 (Encrypted
Channel)** di level transport — terpisah dari enkripsi custom yang sudah
terbukti di webshell `agent.php` (T1001).

Sempat dicoba cross-check ke `sourcetype=suricata` (`event_type=tls`) buat
cari handshake TLS asli di sesi ini — **nihil**, gak ada satupun event TLS
tercatat buat `23.22.63.114` di seluruh dataset Suricata yang ada. Tapi ini
**bukan bukti kuat** ke arah "bukan TLS asli": rentang waktu capture
Suricata yang tersedia cuma sampai `16:22:36` waktu lokal (`22:22:36` UTC) —
cuma **33 detik** setelah sesi `3791` mulai (`22:22:03`), padahal sesi itu
sendiri berlangsung 25,75 menit. Jadi mayoritas sesi `3791` ada **di luar**
jendela waktu capture Suricata yang tersedia — absennya event TLS di sini
lebih karena keterbatasan cakupan data, bukan konfirmasi negatif yang solid.

### 7. Domain C2 & gap kebijakan webfilter (`fgt_utm`)

```
index=botsv1 sourcetype=fgt_utm dstip=23.22.63.114
```

3 event (`subtype=webfilter eventtype=ftgd_allow`), cocok dengan 3 sesi port `1337`
yang sama di tabel atas (`22:10:21`/`22:13:46`/`22:19:10`-an — field `_time` di
`fgt_utm` ini pakai jam device Fortigate, bukan UTC, jadi ada selisih tampilan
dibanding tabel `fgt_traffic` sebelumnya, tapi `sessionid` & byte count-nya identik
— sesi yang sama dilihat dari dua sourcetype berbeda: `fgt_traffic` buat sisi
network, `fgt_utm` buat sisi webfilter/app-control).

Isi event yang penting:

```
hostname="prankglassinebracket.jumpingcrab.com:1337"
url="/poisonivy-is-coming-for-you-batman.jpeg"
service=HTTP action=passthrough
msg="URL belongs to an allowed category in policy" method=domain
cat=26 catdesc="Malicious Websites" crscore=30 crlevel=high
```

> Koreksi: versi sebelumnya nulis hostname-nya `pranklassinebracket` (tanpa
> "g"). Ternyata itu salah baca dari screenshot `fgt_utm`. Ejaan yang benar,
> dikonfirmasi dari `sourcetype=suricata` (field JSON `http.hostname`, bukan
> OCR dari gambar): **`prankglassinebracket.jumpingcrab.com`**.

Dua temuan dari sini:

1. **Domain C2 baru:** `prankglassinebracket.jumpingcrab.com` — `jumpingcrab.com`
   adalah provider Dynamic DNS gratis, pola umum yang dipakai attacker supaya
   bisa ganti-ganti IP backend tanpa ganti nama domain. URL path-nya sendiri
   (`/poisonivy-is-coming-for-you-batman.jpeg`) berisi referensi eksplisit ke
   PoisonIvy (RAT yang dikenal luas) — bukan nama file gambar asli, kemungkinan
   penanda/taunt dari pembuat skenario. Traffic-nya `service=HTTP`, jadi C2 ini
   jalan di atas protokol HTTP walau portnya non-standar (`1337`) — dicatat
   sebagai **T1071.001 (Application Layer Protocol: Web Protocols)**.

   Detail transaksinya sendiri kebuka lengkap lewat `sourcetype=suricata`
   (`event_type=fileinfo`):

   ```json
   {
     "http": {
       "hostname": "prankglassinebracket.jumpingcrab.com",
       "url": "/poisonivy-is-coming-for-you-batman.jpeg",
       "http_content_type": "image/jpeg",
       "http_method": "GET", "protocol": "HTTP/1.0", "status": 200,
       "length": 107276
     },
     "fileinfo": {"state": "TRUNCATED", "stored": false, "size": 1280}
   }
   ```

   File-nya **104 KB** (`length=107276`), dikasih `Content-Type: image/jpeg`
   — hampir pasti bukan gambar asli, lebih mungkin payload yang disamarkan
   sebagai file gambar (masquerading lewat ekstensi/content-type, bukan cuma
   nama). Suricata cuma sempat extract **1.280 byte pertama** sebelum
   `state="TRUNCATED"` dan `stored=false` — isi file aslinya gak ke-capture,
   tapi metadata transaksinya (hostname, URL, ukuran, content-type) solid
   sebagai bukti **T1105 (Ingress Tool Transfer)** tambahan di luar sesi
   `3791` yang sudah dibahas di bagian 6.

   Konfirmasi lanjutannya ada di `WinEventLog` EventCode `4688` (bagian 5,
   poin 4): persis setelah download ini, ada dua command `move` dari webshell
   yang nge-rename file-nya — `1.jpeg` → `2.jpeg` → **`imnotbatman.jpg`**.
   Jadi payload yang di-download di sini bukan cuma "kelihatan disamarkan"
   dari metadata HTTP doang, tapi **kebukti langsung** di-rename berkali-kali
   di disk oleh attacker sendiri.

2. **Gap kebijakan, bukan gap deteksi:** FortiGuard **sudah benar** mengenali
   domain ini — `cat=26 "Malicious Websites"`, `crlevel=high` — tapi traffic
   tetap **`action=passthrough`** karena profil webfilter (`profile="monitor-all"`)
   yang dipakai policy ini diset cuma monitor, bukan block, untuk kategori
   tersebut (`msg="URL belongs to an allowed category in policy"`). Ini bukan
   mesin deteksi yang gagal — mesinnya benar, tapi konfigurasi kebijakan yang
   membiarkannya lewat.

![fgt_utm webfilter — domain C2 dikategorikan Malicious Websites (crlevel=high) tapi action=passthrough](../splunk/botsv1/assets/botsv1-fgtutm-webfilter-malicious-category-allowed-policy-gap.png)

Satu catatan tambahan dari `sourcetype=suricata`: dari **3.273 event total**
(http, flow, fileinfo) buat `src_ip=23.22.63.114` di seluruh dataset ini,
**gak ada satupun `event_type=alert`**. Padahal ada webshell aktif, brute-force
412 password, dan nama file yang eksplisit nyebut PoisonIvy — ruleset Suricata
di lab ini gak fire signature apapun buat traffic ini. Deteksinya di kasus ini
justru datang dari FortiGuard (`fgt_utm`/kategori webfilter) dan korelasi manual
antar sourcetype, bukan dari NIDS alert.

## Findings

**IOC:**
- Host korban: `we1149srv` / `192.168.250.70` (IIS + Joomla), NAT publik `71.39.18.126`
- Attacker/C2: `23.22.63.114` (`ec2-23-22-63-114.compute-1.amazonaws.com`), ditag
  FortiGuard `applist="Honeypot-Access"`
- Domain C2: `prankglassinebracket.jumpingcrab.com` (Dynamic DNS), dikategorikan
  FortiGuard `cat=26 "Malicious Websites"`, `crlevel=high`
- URL C2: `/poisonivy-is-coming-for-you-batman.jpeg` (104 KB, `Content-Type:
  image/jpeg` — payload disamarkan sebagai gambar, confirmed `sourcetype=suricata`)
- Web shell: `/joomla/agent.php`
- Reverse shell binary: `C:\inetpub\wwwroot\joomla\3791.exe` (dieksekusi lewat
  `cmd.exe` dari webshell, `account=joomla`)
- Payload ter-rename jadi: `imnotbatman.jpg` (dari `1.jpeg`/`2.jpeg`, lewat
  2 command `move` via webshell)
- Endpoint brute-force: `/joomla/administrator/index.php` (`username=admin`,
  412 password unik dicoba, termasuk `batman`)
- Port non-standar: `1337` (webshell check-in awal), `3791` (reverse shell, 25,75 menit)

**Behaviors kunci:**
- Credential brute-force wordlist (412 password unik terhadap `username=admin`
  tetap, tool signature `Python-urllib/2.7`, ~12 req/detik, 1.236 request dalam
  103 detik) — dieksekusi otomatis, bukan exploit kerentanan aplikasi
- Web shell diakses 194x lewat HTTP dengan User-Agent + Referer acak tiap request
  (anti-signature evasion); count 1.236 (brute-force) dan 194 (webshell) ini
  konsisten persis di tiga sourcetype independen (IIS, `stream:http`, Suricata)
- Command OS dieksekusi langsung lewat `agent.php` (`cmd.exe /c "dir"`, `ls`,
  `ifconfig`, account `joomla`), confirmed via `WinEventLog` EventCode 4688
  — T1059.003 (Command and Scripting Interpreter: Windows Command Shell)
- Payload 104 KB diunduh dari C2 (`/poisonivy-is-coming-for-you-batman.jpeg`,
  `Content-Type: image/jpeg`) — disamarkan sebagai file gambar, isi asli gak
  ke-capture (Suricata truncated di 1.280 byte), lalu **di-rename 2x jadi
  `imnotbatman.jpg`** lewat webshell (confirmed via EventCode 4688)
- Dua channel command-and-control jalan **paralel**: `agent.php` (account
  `joomla` — file ops, polling `dir`) dan `3791.exe` (account `IUSR` — recon,
  `ping`/`nslookup` ke domain C2 sebelum fetch payload)
- Komunikasi webshell terenkripsi/encoded: tiap respons dibungkus tag hex acak
  berisi blob non-base64-polos (dikonfirmasi dari isi `dest_content`)
- Sesi reverse shell port `3791` ditag `app="ssl"` oleh `stream:tcp` (mirip
  TLS handshake), tapi sertifikat gak ke-capture penuh — kandidat T1573
  (Encrypted Channel), belum terkonfirmasi 100% TLS asli vs byte yang menyamar
- `3791.exe` dieksekusi lewat webshell jauh sebelum sesi network-nya resmi
  tercatat di firewall (`21:56:18` vs `22:22:03`, selisih ~26 menit) — proses
  jalan paralel, bukan hand-off sekuensial "webshell berhenti baru reverse
  shell mulai"
- Transfer data besar (1,3 MB) masuk ke server lewat sesi reverse shell, arah
  kebalikan dari pola exfiltrasi
- FortiGuard sudah benar mengklasifikasikan domain C2 sebagai `Malicious
  Websites`/`crlevel=high`, tapi traffic tetap lolos (`action=passthrough`)
  karena profil webfilter policy ini diset monitor-only, bukan block — gap
  kebijakan, bukan gap deteksi

**Yang di-rule-out secara eksplisit:**
- `108.161.187.134:80` — `hostname="update.joomla.org"`, URL manifest resmi
  (`jed/list.xml`, `core/list.xml`, dll), `cat=52 "Information Technology"` —
  perilaku bawaan Joomla Update Component, bukan C2
- Hosting AWS EC2 pada `23.22.63.114` — bukan indikator legitimasi
- Hipotesis "exfiltrasi" di sesi port `3791` — dibantah oleh arah byte (`rcvdbyte` >
  `sentbyte`, data masuk bukan keluar)
- Hipotesis "upload `agent.php` lewat port `3791`" — dibantah oleh timeline (webshell
  sudah aktif 26 menit sebelum sesi `3791` terbuka)

**Gap telemetry:**
- Tidak ada event Sysmon EventID 11 (FileCreate) untuk `agent.php` — mekanisme upload
  awal webshell tidak terkonfirmasi dari data yang tersedia
- Momen/password mana yang berhasil login tidak ada di capture sama sekali —
  traffic dari `23.22.63.114` kosong total ~8,5 menit (`21:46:51`–`21:55:22`)
  antara percobaan brute-force terakhir dan pemakaian pertama `agent.php`;
  keberhasilannya cuma bisa disimpulkan tidak langsung dari kemunculan webshell
- Skema/kunci enkripsi persis komunikasi webshell (tag hex + blob non-base64-polos)
  belum dicoba dipecahkan — baru sebatas konfirmasi bahwa obfuscation-nya memang ada
- Status `app="ssl"` di sesi reverse shell `3791` tidak disertai field sertifikat
  (`ssl_subject`/`ssl_cert_md5`/dst kosong) — gak bisa dipastikan apakah ini TLS
  asli atau cuma byte yang menyamar TLS; `stream:tcp` juga cuma nangkep ~49 KB
  dari total 1,3 MB yang tercatat `fgt_traffic`, jadi gak lengkap buat kesimpulan final
- Cross-check ke Suricata (`event_type=tls`) buat sesi `3791` nihil hasil, tapi
  capture Suricata yang tersedia berhenti 33 detik setelah sesi ini mulai —
  gak cukup buat konfirmasi/bantah T1573 secara definitif
- Isi asli payload `/poisonivy-is-coming-for-you-batman.jpeg` (104 KB) gak
  ke-capture — Suricata cuma nyimpen 1.280 byte pertama lalu truncated
- Suricata gak fire `alert` apapun buat IP ini sepanjang dataset yang ada
  (0 dari 3.273 event) — ruleset-nya gak ke-tune buat pola serangan ini

## Detection takeaway

- **Log web (IIS/Apache) dengan satu User-Agent script (`Python-urllib`, `curl`,
  `libwww-perl`, dll) yang membombardir endpoint admin CMS puluhan/ratusan request
  per menit** — signature reliable buat brute-force/exploit tool otomatis, sulit
  dipalsukan karena tool jarang spoof UA-nya sendiri di fase awal.
- **Rate-limit/lockout di form login admin CMS** (percobaan login gagal
  beruntun dari satu IP/sesi) — kasus ini 412 percobaan password dalam 103 detik
  lolos tanpa hambatan; lockout setelah beberapa kali gagal akan memutus
  brute-force ini jauh sebelum sempat berhasil.
- **Proses app pool/worker web server (`IIS APPPOOL\*`, `w3wp.exe`) yang bikin
  koneksi outbound ke internet di luar port 80/443/database** — app pool secara
  desain tidak butuh egress sembarangan; Sigma rule arahnya: "parent process
  w3wp.exe atau sejenis, destination port bukan whitelist (80,443,1433,3306,...)".
- **Korelasi HTTP access ke endpoint mencurigakan diikuti sesi TCP mentah ke IP yang
  sama dalam waktu <1 menit** — pola hand-off web shell → reverse shell; firewall
  session log (`fgt_traffic`) yang punya field `appcat`/`applist` custom (seperti
  `Honeypot-Access`) sebaiknya alert langsung terlepas dari `action=allow/deny`.
- **Perhatikan arah byte (`sentbyte` vs `rcvdbyte`), bukan cuma total volume**, saat
  menilai sesi mencurigakan sebagai exfiltrasi vs ingress transfer — kesimpulan
  arahnya bisa terbalik kalau cuma lihat angka besar tanpa cek arahnya.
- **NIDS (Suricata/Snort) yang gak fire alert bukan berarti traffic-nya bersih**:
  di kasus ini NIDS nihil alert sama sekali walau ada webshell aktif dan nama
  file eksplisit nyebut malware — jangan jadiin "zero alert dari NIDS" sebagai
  sinyal aman; perlu dikombinasi sama sourcetype lain (web log, firewall app
  tagging) yang kebetulan nangkep di kasus ini lewat jalur lain.
- **Audit profil webfilter per kategori FortiGuard, bukan cuma pasang-dan-lupa**:
  kasus ini `crlevel=high`/`cat=26 Malicious Websites` sudah benar terdeteksi tapi
  policy-nya `profile="monitor-all"` sehingga tetap `action=passthrough`. Kategori
  risiko tinggi (`crlevel=high`/`critical`) semestinya default **block**, bukan
  monitor — cek konfigurasi profil webfilter yang dipakai, jangan asumsikan
  "kategori sudah terdeteksi" berarti "sudah diblokir".

## References

- Dataset: [github.com/splunk/botsv1](https://github.com/splunk/botsv1)
- MITRE ATT&CK: [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [T1505.003](https://attack.mitre.org/techniques/T1505/003/), [T1036](https://attack.mitre.org/techniques/T1036/), [T1571](https://attack.mitre.org/techniques/T1571/), [T1105](https://attack.mitre.org/techniques/T1105/), [T1071.001](https://attack.mitre.org/techniques/T1071/001/), [T1001](https://attack.mitre.org/techniques/T1001/), [T1573](https://attack.mitre.org/techniques/T1573/) (kandidat)
- Writeup lain dari lab yang sama: [`botsv1-cerber-ransomware-bobsmith.md`](botsv1-cerber-ransomware-bobsmith.md), [`botsv1-acunetix-vulnscan-40-80-148-42.md`](botsv1-acunetix-vulnscan-40-80-148-42.md)
