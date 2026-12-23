# Analysis notes — Web Shell & C2 Joomla (`we1149srv`)

Status: **selesai, sudah dirangkum jadi writeup final** di
[`writeups/botsv1-joomla-webshell-c2.md`](../../../writeups/botsv1-joomla-webshell-c2.md).
Kasus ini lebih ringkas dari `bob.smith` (part 1) — semua query SPL dan tabel bukti
inti sudah ditulis lengkap langsung di body writeup final, jadi folder ini cuma
nyimpen satu bukti tambahan yang **tidak masuk** writeup karena memang ruled-out,
supaya jalur investigasi yang gak lanjut tidak hilang jejaknya.

## Jalur yang di-rule-out: `71.39.18.122`

Saat pivot ke `fgt_traffic` mencari destinasi `IIS APPPOOL\joomla` yang outbound ke
`23.22.63.114:1337`, sempat ketemu gak sengaja IP `71.39.18.122` (beda satu digit
terakhir dari NAT host ini, `71.39.18.126`) yang menerima scan Telnet/SMB/DCE-RPC/
SSH/SIP dari puluhan negara:

```
index=botsv1 sourcetype=fgt_traffic dstip="71.39.18.122"
| table _time, dstcountry, dstip, dstport, srccountry, srcip, srcport, service
```

![fgt_traffic scanning noise ke 71.39.18.122, ruled out](../assets/botsv1-fgttraffic-scanning-noise-71-39-18-122-ruled-out.png)

Dicek lewat field `transip` di event `srcip=192.168.250.70` (lihat writeup final,
bagian "Konfirmasi NAT") — **tidak ada** event yang `transip`-nya `71.39.18.122`.
Kesimpulan: ini internet background scanning yang gak berhubungan sama host/kasus
ini, cuma kebetulan satu blok IP yang berdekatan. Dicatat di sini biar jelas kenapa
IP ini gak muncul di writeup final.

## Sumber data mentah (tidak dicommit)

Hasil export query dalam proses investigasi (sebelum dirangkum jadi tabel di
writeup) ada di `scratchpad/` (gitignored, gak dicommit):
- `traffict-attacker-23.22.63.114.csv` — raw `fgt_traffic` untuk sesi port 1337/3791
- `upload&rev-shell-23.22.63.114.csv` — raw log web IIS (`administrator/index.php`,
  `agent.php`)
