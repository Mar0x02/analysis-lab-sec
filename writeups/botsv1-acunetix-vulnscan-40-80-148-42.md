# Splunk BOTS v1 — Vulnerability Scan Otomatis (Acunetix WVS) dari `40.80.148.42`

- **Lab:** [splunk/botsv1](../splunk/botsv1)
- **Dataset:** [github.com/splunk/botsv1](https://github.com/splunk/botsv1) (`botsv1-attack-only.tgz`)
- **Tool(s):** Splunk Enterprise + Splunk Add-on for Microsoft Windows
- **ATT&CK technique(s):** T1595.002

## Scenario

Ditemukan saat investigasi log IIS host `we1149srv` (`192.168.250.70`): satu IP
(`40.80.148.42`) menghasilkan volume request yang jauh lebih besar dan lebih
"berisik" dari traffic web normal. Awalnya diduga brute-force (dilihat dari query
dan pola timing-nya), tapi perlu diverifikasi dulu sebelum diklaim sebagai teknik
tertentu — ternyata datanya nunjukin sesuatu yang berbeda.

## Investigation

### 1. Volume & rentang waktu

IP ini ketemu gak sengaja saat investigasi `23.22.63.114` di log IIS host yang
sama — volume request dari `40.80.148.42` jauh lebih besar dan lebih "berisik",
jadi ditelusuri terpisah:

```
index=botsv1 sourcetype=iis c_ip="40.80.148.42"
| stats earliest(_time) as first_seen, latest(_time) as last_seen, count
| convert ctime(first_seen) ctime(last_seen)
```

Hasil: **20.967 event**, `first_seen=2016-08-10 21:36:45`,
`last_seen=2016-08-10 22:22:27` — rentang **45,7 menit**,
rata-rata **~7,6 request/detik** sustained dari satu IP. Ini di luar pola
browsing manusia.

![Stats first_seen/last_seen/count — total 20.967 event](../splunk/botsv1/assets/botsv1-iis-acunetix-first-last-seen-full.png)

Breakdown `sc_status` penuh:

| Status | Count |
|---|---|
| 303 | 11.076 |
| 200 | 6.292 |
| 404 | 2.009 |
| 500 | 1.522 |
| 403 | 26 |
| 301 | 18 |
| 304 | 15 |
| 405 | 7 |
| 417 | 1 |
| 501 | 1 |

![Breakdown sc_status full — 20.967 event](../splunk/botsv1/assets/botsv1-fgt-iis-acunetix-sc-status-breakdown-full.png)

`500` (1.522 event) konsisten dengan payload yang bikin error di backend —
sinyal awal ada percobaan injeksi, bukan browsing biasa.

### 2. Identifikasi tool — signature-nya literal ada di traffic

Dari sampel 10.000 baris pertama, ditemukan string dan HTTP method yang
**menyebut nama tool-nya sendiri** — gak perlu inferensi:

- URI `/acunetix-wvs-test-for-some-inexistent-file` (404 — memang sengaja test
  custom error page)
- URI `DEBUG /acunetix_invalid_filename.aspx`
- POST ke `/joomla/administrator/index.php` dengan param `name=acunetix_test`
  (76 hit total ke endpoint admin, **tidak satupun** berisi kombinasi
  username/password — ini payload test bawaan tool, bukan percobaan login,
  jadi hipotesis awal "brute-force" tidak didukung data)
- HTTP method non-standar yang dipakai buat tes verb handling server:

| `_time` | Method | URI |
|---|---|---|
| `21:37:14` | OPTIONS | `/` |
| `21:37:25` | TRACE | `/rNd82ff7QA` |
| `21:37:25` | TRACK | `/rNd82ff7QA` |
| `21:37:27` | **ACUNETIX** | `/9768502` |
| `21:37:39` | DEBUG | `/acunetix_invalid_filename.aspx` |
| `21:38:00` | PROPFIND | `/` |

Method HTTP literal bernama `ACUNETIX` ini konfirmasi tegas: traffic berasal
dari **Acunetix Web Vulnerability Scanner**, tool vulnerability scanning
otomatis komersial.

### 3. Fuzzing SQLi & XSS — lewat parameter DAN header (User-Agent, Referer)

```
index=botsv1 sourcetype=iis c_ip="40.80.148.42" (cs_uri_query="*UNION*SELECT*" OR cs_uri_query="*sleep(*" OR cs_User_Agent="*sleep(*" OR cs_Referer="*sleep(*")
| stats count
```

Hasil: **215 event** (dari total 20.967) mengandung pola `UNION SELECT` atau
`sleep(` time-based blind SQLi. Contoh payload yang ditemukan di sampel
(posisinya **bukan cuma di parameter URL**, tapi juga disisipkan di header
`cs_User_Agent` dan `cs_Referer`):

| Posisi payload | Contoh |
|---|---|
| `cs_uri_query` | `param=-1+UNION+SELECT+GROUP_CONCAT(table_name)+FROM+information_schema.tables` |
| `cs_Referer` | `-1);+waitfor+delay+'0:0:3'+--` |
| `cs_Referer` | `if(now()=sysdate(),sleep(9),0)/*...` (nested time-based blind) |
| `cs_User_Agent` | `12345'"\'\");|]*%00{%0d%0a<%00>%bf%27'💩` (garbage-fuzzing, tes error disclosure) |

Pola XSS juga ditemukan (144 di sampel 10k): `<script>alert(12345)</script>`,
`<svg/onload=alert(1)>`, termasuk ke path platform **non-Joomla**
(`railo-context/admin/update.cfm` — ColdFusion, `tomcat-docs/.../hello.jsp` —
Tomcat, `_layouts/scriptresx.ashx` — SharePoint). Scanner-nya menembak profil
scan generik ke semua kemungkinan platform, tidak spesifik tahu server ini
Joomla.

### 4. Verifikasi lewat `stream:http` — hostname asli & konfirmasi tidak ada kebocoran data

Log IIS (W3C) di atas cuma metadata — gak nangkep header/body asli. Export penuh
`sourcetype=stream:http` buat IP ini (684.204 baris, ~124 MB, kelewat besar buat
dibuka langsung) diproses pakai `grep` lokal:

```
sourcetype=stream:http c_ip="40.80.148.42" dest_ip="192.168.250.70"
```

Dua temuan utama:

1. **Hostname publik asli target**: header redirect `Location:` yang
   dibalikin server konsisten nunjuk ke **`imreallynotbatman.com`** (86.087
   kemunculan). Response header juga bongkar stack backend-nya:
   `Server: Microsoft-IIS/8.5`, `X-Powered-By: PHP/5.5.38`.

   Contoh satu event (payload time-based blind SQLi di parameter
   `searchword`, server balas `303` redirect ke halaman yang sama):

   ```
   Location: http://imreallynotbatman.com/joomla/index.php/component/search/
   ?searchword=(select(0)from(select(sleep(3)))v)/*'...
   Server: Microsoft-IIS/8.5
   X-Powered-By: PHP/5.5.38
   ```

2. **Konfirmasi tidak ada SQLi yang berhasil** — kali ini dicek dari **isi
   body response**, bukan cuma status code:

   | Dicari di response body | Hasil |
   |---|---|
   | Nama tabel default Joomla (`jos_users`, `jos_session`, `jos_content`) | 0 kemunculan |
   | Error disclosure MySQL/PHP (`Warning: mysql_...`, `SQL syntax`) | 0 kemunculan |
   | `information_schema` di response | 3 kemunculan — semuanya payload request yang ke-*echo* balik di `uri_query`/`Location` header, bukan data asli yang kecuri |

   Ini memperkuat kesimpulan **T1595.002** di atas: bukan cuma "gak ada status
   code aneh", tapi isi response body-nya sendiri udah dicek langsung dan
   memang nihil data bocor.

## Findings

**IOC:**
- Sumber: `40.80.148.42`
- Target: `we1149srv` (`192.168.250.70`), hostname publik `imreallynotbatman.com`
- Stack backend: `Microsoft-IIS/8.5`, `PHP/5.5.38`
- Tool teridentifikasi: Acunetix Web Vulnerability Scanner (signature literal
  di URI, HTTP method, dan parameter)
- Rentang: `2016-08-10 21:36:45` – `22:22:27` UTC, 20.967 event

**Behaviors kunci:**
- Fuzzing SQLi (215+ event, time-based blind + UNION-based + boolean-based)
  dan XSS (144+ di sampel) ke parameter URL **dan** header `User-Agent`/`Referer`
- HTTP method non-standar (`TRACE`, `TRACK`, `PROPFIND`, `DEBUG`, `ACUNETIX`)
  buat tes verb handling server
- Scan generik lintas platform (Joomla, ColdFusion, Tomcat, SharePoint) —
  tidak tertarget spesifik
- POST ke form admin Joomla pakai payload test tool (`acunetix_test`), **bukan**
  percobaan credential — awalnya disangka brute-force, terbantahkan dari data

**Yang di-rule-out secara eksplisit:**
- Hipotesis brute-force — tidak ada kombinasi username/password di request
  manapun ke endpoint admin
- T1190 (Exploit Public-Facing Application) — **tidak ada bukti** eksploitasi
  berhasil dari IP ini. Dicek dua lapis: status code (gak ada pola sukses yang
  konsisten) **dan** isi body response via `stream:http` (gak ada tabel Joomla
  atau error DB yang bocor). Beda dengan kasus `23.22.63.114`
  ([writeup terpisah](botsv1-joomla-webshell-c2.md)) yang terbukti berhasil
  menjatuhkan web shell.
- Hubungan dengan kasus webshell `23.22.63.114` — scan ini berakhir
  `22:22:27`, 24 detik setelah sesi reverse shell `23.22.63.114` di port `3791`
  mulai (`22:22:03`). **Kedekatan waktu ini dicatat sebagai observasi, bukan
  kesimpulan** — IP sumber beda total, tool beda, dan tidak ada bukti langsung
  yang menghubungkan keduanya jadi satu aktor/kampanye yang sama.

## Detection takeaway

- **String/HTTP method/parameter literal dari scanner komersial** (`acunetix`,
  `ACUNETIX` sebagai method, dll) adalah IOC dengan false-positive rate hampir
  nol — layak jadi signature terpisah yang auto-block/alert tinggi begitu
  muncul, tanpa perlu scoring tambahan.
- **HTTP method di luar `GET`/`POST`/`HEAD` standar** (`TRACE`, `TRACK`,
  `PROPFIND`, `DEBUG`, atau method custom apapun) ke web app produksi — batasi
  verb yang diizinkan di level web server (IIS request filtering), dan alert
  begitu ada percobaan verb lain.
- **Payload injeksi (SQLi/XSS) yang muncul di header `User-Agent`/`Referer`,
  bukan cuma query/body** — WAF/IDS perlu inspect header juga, bukan cuma
  parameter request; banyak rule default cuma cek body/query string.
- **Rate per source IP** (~7,6 request/detik sustained selama 45+ menit) jauh
  di atas pola browsing manusia — threshold rate-based alerting per `c_ip`
  akan nangkep ini terlepas dari isi payload-nya.
- **Status code/metadata saja gak cukup buat mastiin eksploitasi gagal atau
  berhasil** — butuh log yang nyimpen body response asli (`stream:http`, full
  packet capture) buat benar-benar ngecek ada data yang bocor atau nggak.
  Log IIS W3C biasa cukup buat deteksi awal, tapi gak cukup buat kesimpulan
  forensik final soal dampak.

## References

- Dataset: [github.com/splunk/botsv1](https://github.com/splunk/botsv1)
- MITRE ATT&CK: [T1595.002](https://attack.mitre.org/techniques/T1595/002/)
- Writeup lain dari lab yang sama: [`botsv1-cerber-ransomware-bobsmith.md`](botsv1-cerber-ransomware-bobsmith.md), [`botsv1-joomla-webshell-c2.md`](botsv1-joomla-webshell-c2.md)
