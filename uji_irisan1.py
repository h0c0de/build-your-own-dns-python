"""Irisan 1 — header, nama, pointer kompresi, kueri emas."""
import sys

sys.path.insert(0, ".")

from dnsku import A, GalatDNS, Pesan, buat_kueri, dekode_nama, enkode_nama

lulus = 0


def cek(kondisi, pesan):
    global lulus
    assert kondisi, pesan
    lulus += 1


def cek_galat(fungsi, pesan):
    global lulus
    try:
        fungsi()
    except GalatDNS:
        lulus += 1
        return
    raise AssertionError(f"tidak naik GalatDNS: {pesan}")


# --- Kueri emas: byte dihitung tangan dari RFC 4.1 -------------------
# id 1234, RD, QD=1, example.com A IN
EMAS = bytes.fromhex(
    "1234" "0100" "0001" "0000" "0000" "0000"
    "07" "6578616d706c65" "03" "636f6d" "00"
    "0001" "0001")
k = buat_kueri("example.com", A, id=0x1234)
cek(k.ke_wire() == EMAS, "kueri example.com/A byte-exact")
p = Pesan.dari_wire(EMAS)
cek(p.id == 0x1234 and p.rd and not p.qr and p.rcode == 0,
    "header kueri terurai")
cek(p.pertanyaan == [("example.com", A, 1)], "pertanyaan terurai")

# --- Nama -------------------------------------------------------------
cek(enkode_nama("") == b"\x00", "akar = satu nol")
cek(enkode_nama("example.com") == b"\x07example\x03com\x00",
    "enkode nama dua label")
cek(dekode_nama(b"\x07example\x03com\x00", 0) == ("example.com", 13),
    "dekode nama + posisi sesudah")
cek_galat(lambda: enkode_nama("a" * 64 + ".com"), "label 64 ditolak")
cek_galat(lambda: dekode_nama(b"\x07examp", 0), "label terpotong ditolak")

# Pointer: nama kedua menunjuk sufiks "com" di offset 8 paket buatan
paket = b"\x07example\x03com\x00" + b"\x03www\xc0\x08"
nama, sesudah = dekode_nama(paket, 13)
cek(nama == "www.com" and sesudah == 19, "pointer ke sufiks bekerja")
# Pointer-ke-pointer
paket2 = paket + b"\xc0\x0d"
nama, _ = dekode_nama(paket2, 19)
cek(nama == "www.com", "pointer ke pointer bekerja")
# Posisi sesudah berhenti di pointer pertama, bukan di target
nama, sesudah = dekode_nama(b"\xc0\x02\x03com\x00", 0)
cek(nama == "com" and sesudah == 2, "posisi sesudah = lewat pointer saja")

# Putaran pointer: menunjuk dirinya sendiri & saling menunjuk
cek_galat(lambda: dekode_nama(b"\xc0\x00", 0), "pointer ke diri ditolak")
cek_galat(lambda: dekode_nama(b"\xc0\x02\xc0\x00", 0),
          "putaran dua pointer ditolak")
# Label cadangan 01 / 10
cek_galat(lambda: dekode_nama(b"\x40abc\x00", 0), "label tipe 01 ditolak")
cek_galat(lambda: dekode_nama(b"\x80abc\x00", 0), "label tipe 10 ditolak")
cek_galat(lambda: dekode_nama(b"\xc0", 0), "pointer terpotong ditolak")

# Bendera header lengkap bolak-balik
p2 = Pesan(id=9, qr=True, aa=True, tc=True, ra=True, rcode=3)
p2.pertanyaan.append(("x.id", A, 1))
p3 = Pesan.dari_wire(p2.ke_wire())
cek((p3.qr, p3.aa, p3.tc, p3.ra, p3.rcode) == (True, True, True, True, 3),
    "bendera QR/AA/TC/RA/RCODE bolak-balik")

print(f"irisan 1: {lulus} cek lulus")
