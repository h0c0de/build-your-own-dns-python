# Build Your Own — DNS

**Format pesan DNS (RFC 1035)** dalam Python murni: header,
nama dengan **kompresi pointer**, empat seksi pesan, RDATA
bertipe (A/AAAA/NS/CNAME/PTR/MX/SOA/TXT/SRV), penulis yang
memampatkan sufiks seperti §4.1.4, dan resolver stub.
Diferensial dua arah melawan `dnspython`: wire build ini
dibaca utuh oleh mereka (kompresi termasuk), wire mereka
dibaca utuh oleh build ini.

## Isi

| Berkas | Isi |
|---|---|
| `dnsku.py` | Nama + kompresi, pesan + RDATA, resolver stub UDP |
| `uji_irisan1.py` … `uji_irisan3.py` | Uji per irisan (irisan 2–3 perlu `dnspython`) |

## Memakai

```python
from dnsku import tanya, A, MX

jawab = tanya("example.com", A, server="8.8.8.8")
for r in jawab.jawaban:
    print(r.nama, r.ttl, r.rdata)     # 93.184.216.34

from dnsku import Pesan
p = Pesan.dari_wire(jawab.ke_wire())  # tulis ulang berkompresi
```

## Tiga hal yang menentukan

1. **Pointer kompresi menunjuk sufiks, bukan nama.** Penulis
   yang benar mengingat offset *setiap sufiks* yang pernah
   ditulis (`com`, `example.com`, …) dan mengganti kemunculan
   berikutnya dengan pointer 2 byte. Pembaca yang benar
   berhenti menghitung "posisi sesudah" di pointer pertama —
   bukan di targetnya.
2. **Pointer bisa menunjuk pointer** — dan bisa berputar.
   Pembaca mengikuti rantai ke mana pun sambil membawa
   himpunan offset yang sudah dikunjungi; putaran adalah
   galat, bukan lingkaran abadi.
3. **RDATA adalah wilayah nama juga.** CNAME/MX/SOA/SRV
   membawa nama di dalam RDATA-nya, dan nama itu ikut
   berkompresi — rdlength dihitung *sesudah* rdata ditulis,
   dari byte yang benar-benar terbit.

## Kejujuran lingkup

Resolver hanya UDP; tanggapan terpotong (TC) dikembalikan
apa adanya bertanda `.tc`, tanpa fallback TCP diam-diam.
EDNS tidak dibuat; tipe rekod tak dikenal lewat sebagai
RDATA mentah (RFC 3597). Di sandbox build ini UDP diblokir
penuh (probe EPERM), jadi irisan 3 menguji resolver lewat
transport suntikan dengan byte asli dnspython sebagai lawan.

## Lisensi

Kode: MIT. RFC 1035 © IETF Trust. `dnspython` hanya wasit
uji, tidak disertakan.
