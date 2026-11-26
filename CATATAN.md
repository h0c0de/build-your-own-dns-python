# Catatan — Build 33: DNS (RFC 1035)

## Irisan 1 — Header, nama, kueri emas (17 cek)

Kueri example.com/A dengan id 0x1234 dan RD terpasang dihitung
tangan dari format §4.1 (`1234 0100 0001 …`) dan cocok
byte-exact dengan keluaran `buat_kueri`. Ujian nama mencakup
bagian yang biasanya hanya dibaca sepintas di RFC: pointer ke
sufiks tengah, pointer-ke-pointer, posisi-sesudah yang berhenti
di pointer pertama, dua bentuk putaran (ke diri sendiri dan
saling menunjuk), label cadangan 01/10, dan label 64 byte.

## Irisan 2 — Diferensial dnspython (17 cek)

Pesan berisi 8 rekod (MX, A, NS, CNAME, SOA, TXT dua-string,
SRV, AAAA) ditulis berkompresi — pointer `\xc0\x0c` ke nama
pertanyaan terbukti hadir di wire — dan dnspython membacanya
utuh: semua nilai, TTL, dan string cocok. Arah sebaliknya:
tanggapan yang disusun dnspython (`make_response` + rrset)
kubaca utuh, termasuk SOA sebagai dict enam bidang.

Dua temuan harness, keduanya di sisi wasit dan didokumentasikan
di uji: `.strings` TXT dnspython adalah *tuple* (perbandingan
harus menormalkan), dan `rrset.from_text` dengan nama pemilik
tanpa titik akhir membuat nama *relatif* yang menolak ditulis
ke wire — nama pemilik di uji harus absolut (`example.com.`).

## Irisan 3 — Resolver (5 cek + probe lingkungan)

Probe membuktikan sandbox VM ini memblokir UDP *sepenuhnya*:
`sendto` loopback 127.0.0.1 pun `PermissionError: EPERM`
(sepola dengan larangan tailnet yang sudah dikenal di seri
ini; TCP tidak terpengaruh). Mengikuti preseden build 8 —
dokumentasikan, jangan pura-pura — resolver diberi jahitan
`pabrik_socket`: uji menyuntikkan transport yang mengantar
byte kueri asli ke penanggap dnspython dan mengembalikan byte
tanggapannya. Seluruh logika resolver (bangun kueri, kirim,
urai, verifikasi id, penolakan id salah) berjalan; yang
diganti hanya syscall-nya. Jalur bawaan tetap socket UDP asli
dan akan berjalan di lingkungan normal. Total: **39 cek**.
