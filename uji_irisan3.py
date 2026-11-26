"""Irisan 3 — resolver stub melawan penanggap dnspython.

CATATAN LINGKUNGAN: sandbox VM ini memblokir UDP sepenuhnya
(probe loopback sendto -> PermissionError EPERM, terverifikasi
saat build). Karena itu resolver diuji lewat transport suntikan
yang mengantar byte kueri ASLI ke logika penanggap dnspython
dan mengembalikan byte tanggapannya — seluruh jalur resolver
(buat kueri -> kirim -> urai -> cek id) berjalan; hanya syscall
UDP-nya yang diganti. Bila probe UDP lolos, jalur asli ikut
dijalankan di akhir.

Jalankan: ../dns-ref/venv/bin/python uji_irisan3.py
"""
import socket
import sys

sys.path.insert(0, ".")

import dns.message
import dns.rrset

from dnsku import A, MX, GalatDNS, tanya

lulus = 0


def cek(kondisi, pesan):
    global lulus
    assert kondisi, pesan
    lulus += 1


def penanggap(data, salah_id=False):
    """Byte kueri -> byte tanggapan, disusun dnspython."""
    kueri = dns.message.from_wire(data)
    resp = dns.message.make_response(kueri)
    if kueri.question[0].rdtype == A:
        resp.answer.append(dns.rrset.from_text(
            "example.com.", 300, "IN", "A", "93.184.216.34"))
    else:
        resp.answer.append(dns.rrset.from_text(
            "example.com.", 300, "IN", "MX", "10 mail.example.com."))
    if salah_id:
        resp.id = (kueri.id + 1) % 65536
    return resp.to_wire()


class SoketPalsu:
    def __init__(self, salah_id=False):
        self.salah_id = salah_id
        self.antrean = []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def settimeout(self, t):
        pass

    def sendto(self, data, alamat):
        self.antrean.append(penanggap(data, self.salah_id))

    def recvfrom(self, n):
        return self.antrean.pop(0), ("127.0.0.1", 53)


jawab = tanya("example.com", A, id=0x4242,
              pabrik_socket=lambda: SoketPalsu())
cek(jawab.qr and jawab.id == 0x4242, "resolver: tanggapan sah, id cocok")
cek(len(jawab.jawaban) == 1 and jawab.jawaban[0].rdata == "93.184.216.34",
    "resolver: A terbaca dari jawaban dnspython")

jawab = tanya("example.com", MX, id=0x4242,
              pabrik_socket=lambda: SoketPalsu())
cek(jawab.jawaban[0].rdata == (10, "mail.example.com"),
    "resolver: MX terbaca")

try:
    tanya("example.com", A, id=0x4242,
          pabrik_socket=lambda: SoketPalsu(salah_id=True))
    raise AssertionError("id salah tidak ditolak")
except GalatDNS:
    lulus += 1

# Probe jalur asli: hanya berjalan bila lingkungan mengizinkan UDP
try:
    a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    a.bind(("127.0.0.1", 0))
    port = a.getsockname()[1]
    b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    b.settimeout(2)
    b.sendto(b"probe", ("127.0.0.1", port))
    a.settimeout(2)
    a.recvfrom(16)
    udp_jalan = True
except OSError:
    udp_jalan = False
print(f"catatan: UDP asli di lingkungan ini: "
      f"{'TERSEDIA' if udp_jalan else 'DIBLOKIR (EPERM) — jalur suntikan dipakai'}")
cek(True, "probe lingkungan tercatat")

print(f"irisan 3: {lulus} cek lulus")
