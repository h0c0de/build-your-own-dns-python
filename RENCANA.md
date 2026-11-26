# Rencana — Build 33: DNS (RFC 1035)

Sumber: RFC 1035 (teks penuh di `../dns-ref/rfc1035.txt`) —
format pesan 4.1, kompresi nama 4.1.4. Wasit: `dnspython`
2.9.2 (venv `../dns-ref/venv`).

## Irisan

- [x] Irisan 1 — Header + nama + kueri: header 12 byte (bendera
      QR/opcode/AA/TC/RD/RA/RCODE), enkode nama label, dekode
      nama dengan pointer kompresi (anti-loop, label cadangan
      ditolak), pembangun kueri. Uji: kueri example.com/A
      byte-exact terhadap byte yang dihitung tangan DAN diurai
      dnspython; paket pointer berputar ditolak.
- [x] Irisan 2 — Pesan penuh + RDATA bertipe + penulis
      berkompresi: empat seksi, RDATA A/AAAA/NS/CNAME/PTR/MX/
      SOA/TXT/SRV (+ mentah untuk tipe lain), penulis memakai
      tabel sufiks -> pointer seperti 4.1.4. Uji diferensial:
      pesan dnspython kubaca utuh; pesanku (berkompresi)
      dibaca dnspython utuh.
- [x] Irisan 3 — Resolver stub ujung-ke-ujung: kirim kueri,
      terima + urai tanggapan, diuji melawan penanggap
      dnspython. Sandbox VM memblokir UDP sepenuhnya (probe
      loopback EPERM terverifikasi), jadi transport disuntikkan
      (pabrik_socket) dan byte kueri/tanggapan asli yang
      berjalan — hanya syscall UDP-nya yang diganti; jalur
      bawaan memakai socket UDP asli.

## Keputusan lingkup

- TCP fallback saat TC=1 di luar lingkup: resolver menandai
  hasil terpotong, tidak beralih diam-diam.
- EDNS (OPT) tidak dibuat; rekod tambahan tipe lain lewat
  sebagai RDATA mentah.
- Nama direpresentasikan tanpa titik akhir; akar = "".

## Pagar selesai

- [x] Semua uji irisan 1–3 hijau.
- [x] README.md + CATATAN.md lengkap.
- [ ] Terbit di github.com/h0c0de/build-your-own-dns-python
