"""dnsku — format pesan DNS (RFC 1035) dari nol + resolver stub.

Tiga lapis: nama (label + pointer kompresi 4.1.4), pesan (header
12 byte + empat seksi), dan RDATA bertipe untuk rekod umum.
Penulis memakai kompresi sufiks persis seperti yang RFC
contohkan; pembaca mengikuti pointer ke mana pun ia menunjuk
(termasuk pointer-ke-pointer) sambil menolak putaran.

Nama ditulis tanpa titik akhir ("example.com"); akar = "".
"""

import ipaddress
import socket
import struct

# Tipe rekod
A = 1
NS = 2
CNAME = 5
SOA = 6
PTR = 12
MX = 15
TXT = 16
AAAA = 28
SRV = 33
IN = 1  # kelas Internet

_NAMA_TIPE = {A: "A", NS: "NS", CNAME: "CNAME", SOA: "SOA",
              PTR: "PTR", MX: "MX", TXT: "TXT", AAAA: "AAAA",
              SRV: "SRV"}


class GalatDNS(Exception):
    pass


# ------------------------------------------------------------------
# Nama: enkode & dekode (4.1.3 / 4.1.4)

def _label_bytes(nama):
    if nama in ("", "."):
        return []
    return [bagian.encode("latin-1")
            for bagian in nama.rstrip(".").split(".")]


def enkode_nama(nama):
    """Nama -> byte label tanpa kompresi."""
    keluar = bytearray()
    for label in _label_bytes(nama):
        if not 0 < len(label) <= 63:
            raise GalatDNS(f"label tidak sah: {label!r}")
        keluar.append(len(label))
        keluar += label
    keluar.append(0)
    if len(keluar) > 255:
        raise GalatDNS("nama melebihi 255 byte")
    return bytes(keluar)


def dekode_nama(data, pos):
    """(nama, pos_sesudah) dari data[pos:]. Mengikuti pointer;
    pos_sesudah berhenti tepat sesudah pointer PERTAMA (atau
    sesudah nol penutup bila tanpa pointer) — aturan 4.1.4 yang
    paling sering salah ditulis. Putaran pointer -> GalatDNS."""
    label = []
    loncat = set()
    sesudah = None
    while True:
        if pos >= len(data):
            raise GalatDNS("nama melewati akhir data")
        panjang = data[pos]
        jenis = panjang & 0xC0
        if panjang == 0:
            pos += 1
            if sesudah is None:
                sesudah = pos
            break
        if jenis == 0xC0:
            if pos + 1 >= len(data):
                raise GalatDNS("pointer terpotong")
            tujuan = ((panjang & 0x3F) << 8) | data[pos + 1]
            if sesudah is None:
                sesudah = pos + 2
            if tujuan in loncat:
                raise GalatDNS("putaran pointer kompresi")
            loncat.add(tujuan)
            pos = tujuan
            continue
        if jenis != 0x00:
            raise GalatDNS("tipe label cadangan (01/10) tidak sah")
        pos += 1
        if pos + panjang > len(data):
            raise GalatDNS("label melewati akhir data")
        label.append(data[pos:pos + panjang].decode("latin-1"))
        pos += panjang
        if len(".".join(label)) > 255:
            raise GalatDNS("nama hasil urai melebihi 255 karakter")
    return ".".join(label), sesudah


class PenulisNama:
    """Penulis nama berkompresi: mengingat offset tiap sufiks
    yang sudah ditulis; sufiks terpanjang yang dikenal diganti
    pointer. Hanya offset < 0x4000 yang boleh jadi tujuan."""

    def __init__(self):
        self.tabel = {}

    def tulis(self, keluar, nama):
        labels = _label_bytes(nama)
        i = 0
        while i < len(labels):
            sufiks = tuple(labels[i:])
            if sufiks in self.tabel:
                keluar += struct.pack("!H", 0xC000 | self.tabel[sufiks])
                return
            posisi = len(keluar)
            if posisi < 0x4000:
                self.tabel.setdefault(sufiks, posisi)
            keluar.append(len(labels[i]))
            keluar += labels[i]
            i += 1
        keluar.append(0)


# ------------------------------------------------------------------
# Rekod & pesan

class Rekod:
    __slots__ = ("nama", "tipe", "kelas", "ttl", "rdata")

    def __init__(self, nama, tipe, rdata, kelas=IN, ttl=300):
        self.nama = nama
        self.tipe = tipe
        self.kelas = kelas
        self.ttl = ttl
        self.rdata = rdata

    def __eq__(self, lain):
        return (isinstance(lain, Rekod) and self.nama == lain.nama
                and self.tipe == lain.tipe and self.kelas == lain.kelas
                and self.ttl == lain.ttl and self.rdata == lain.rdata)

    def __repr__(self):
        return (f"Rekod({self.nama} {_NAMA_TIPE.get(self.tipe, self.tipe)}"
                f" ttl={self.ttl} {self.rdata!r})")


def _tulis_rdata(keluar, penulis, tipe, rdata):
    awal = len(keluar)
    if tipe == A:
        keluar += ipaddress.IPv4Address(rdata).packed
    elif tipe == AAAA:
        keluar += ipaddress.IPv6Address(rdata).packed
    elif tipe in (NS, CNAME, PTR):
        penulis.tulis(keluar, rdata)
    elif tipe == MX:
        pref, nama = rdata
        keluar += struct.pack("!H", pref)
        penulis.tulis(keluar, nama)
    elif tipe == SOA:
        penulis.tulis(keluar, rdata["mname"])
        penulis.tulis(keluar, rdata["rname"])
        keluar += struct.pack("!IIIII", rdata["serial"],
                              rdata["refresh"], rdata["retry"],
                              rdata["expire"], rdata["minimum"])
    elif tipe == TXT:
        for potong in rdata:
            if isinstance(potong, str):
                potong = potong.encode("utf-8")
            if len(potong) > 255:
                raise GalatDNS("satu string TXT maksimal 255 byte")
            keluar.append(len(potong))
            keluar += potong
    elif tipe == SRV:
        prio, bobot, port, target = rdata
        keluar += struct.pack("!HHH", prio, bobot, port)
        penulis.tulis(keluar, target)
    else:
        keluar += bytes(rdata)
    return len(keluar) - awal


def _baca_rdata(data, pos, tipe, panjang):
    akhir = pos + panjang
    if tipe == A and panjang == 4:
        return str(ipaddress.IPv4Address(data[pos:akhir])), akhir
    if tipe == AAAA and panjang == 16:
        return str(ipaddress.IPv6Address(data[pos:akhir])), akhir
    if tipe in (NS, CNAME, PTR):
        nama, _ = dekode_nama(data, pos)
        return nama, akhir
    if tipe == MX:
        pref = struct.unpack_from("!H", data, pos)[0]
        nama, _ = dekode_nama(data, pos + 2)
        return (pref, nama), akhir
    if tipe == SOA:
        mname, p = dekode_nama(data, pos)
        rname, p = dekode_nama(data, p)
        angka = struct.unpack_from("!IIIII", data, p)
        return ({"mname": mname, "rname": rname, "serial": angka[0],
                 "refresh": angka[1], "retry": angka[2],
                 "expire": angka[3], "minimum": angka[4]}), akhir
    if tipe == TXT:
        potongan = []
        p = pos
        while p < akhir:
            n = data[p]
            potongan.append(data[p + 1:p + 1 + n])
            p += 1 + n
        return potongan, akhir
    if tipe == SRV:
        prio, bobot, port = struct.unpack_from("!HHH", data, pos)
        target, _ = dekode_nama(data, pos + 6)
        return (prio, bobot, port, target), akhir
    return bytes(data[pos:akhir]), akhir


class Pesan:
    def __init__(self, id=0, qr=False, opcode=0, aa=False, tc=False,
                 rd=False, ra=False, rcode=0):
        self.id = id
        self.qr = qr
        self.opcode = opcode
        self.aa = aa
        self.tc = tc
        self.rd = rd
        self.ra = ra
        self.rcode = rcode
        self.pertanyaan = []   # (nama, tipe, kelas)
        self.jawaban = []      # Rekod
        self.otoritas = []
        self.tambahan = []

    # -- tulis ------------------------------------------------------

    def ke_wire(self):
        bendera = ((0x8000 if self.qr else 0)
                   | ((self.opcode & 0xF) << 11)
                   | (0x0400 if self.aa else 0)
                   | (0x0200 if self.tc else 0)
                   | (0x0100 if self.rd else 0)
                   | (0x0080 if self.ra else 0)
                   | (self.rcode & 0xF))
        keluar = bytearray(struct.pack(
            "!HHHHHH", self.id, bendera, len(self.pertanyaan),
            len(self.jawaban), len(self.otoritas), len(self.tambahan)))
        penulis = PenulisNama()
        for nama, tipe, kelas in self.pertanyaan:
            penulis.tulis(keluar, nama)
            keluar += struct.pack("!HH", tipe, kelas)
        for seksi in (self.jawaban, self.otoritas, self.tambahan):
            for rekod in seksi:
                penulis.tulis(keluar, rekod.nama)
                keluar += struct.pack("!HHI", rekod.tipe, rekod.kelas,
                                      rekod.ttl)
                posisi_panjang = len(keluar)
                keluar += b"\x00\x00"
                panjang = _tulis_rdata(keluar, penulis, rekod.tipe,
                                       rekod.rdata)
                struct.pack_into("!H", keluar, posisi_panjang, panjang)
        return bytes(keluar)

    # -- baca -------------------------------------------------------

    @classmethod
    def dari_wire(cls, data):
        if len(data) < 12:
            raise GalatDNS("pesan lebih pendek dari header")
        (pid, bendera, nq, na, nns, nar) = struct.unpack_from(
            "!HHHHHH", data, 0)
        p = cls(id=pid, qr=bool(bendera & 0x8000),
                opcode=(bendera >> 11) & 0xF, aa=bool(bendera & 0x0400),
                tc=bool(bendera & 0x0200), rd=bool(bendera & 0x0100),
                ra=bool(bendera & 0x0080), rcode=bendera & 0xF)
        pos = 12
        for _ in range(nq):
            nama, pos = dekode_nama(data, pos)
            if pos + 4 > len(data):
                raise GalatDNS("pertanyaan terpotong")
            tipe, kelas = struct.unpack_from("!HH", data, pos)
            pos += 4
            p.pertanyaan.append((nama, tipe, kelas))
        for seksi, jumlah in ((p.jawaban, na), (p.otoritas, nns),
                              (p.tambahan, nar)):
            for _ in range(jumlah):
                nama, pos = dekode_nama(data, pos)
                if pos + 10 > len(data):
                    raise GalatDNS("rekod terpotong")
                tipe, kelas, ttl, rdlen = struct.unpack_from(
                    "!HHIH", data, pos)
                pos += 10
                if pos + rdlen > len(data):
                    raise GalatDNS("rdata melewati akhir data")
                rdata, _ = _baca_rdata(data, pos, tipe, rdlen)
                pos += rdlen
                seksi.append(Rekod(nama, tipe, rdata, kelas, ttl))
        return p


def buat_kueri(nama, tipe, id=0x1234, rd=True):
    p = Pesan(id=id, rd=rd)
    p.pertanyaan.append((nama, tipe, IN))
    return p


# ------------------------------------------------------------------
# Resolver stub (UDP)

def tanya(nama, tipe, server="8.8.8.8", port=53, timeout=5.0,
          id=0x4242, pabrik_socket=None):
    """Kirim satu kueri UDP, kembalikan Pesan tanggapan.
    Bila bendera TC terpasang, Pesan dikembalikan apa adanya
    dengan .tc True — pemanggil yang memutuskan (TCP fallback
    di luar lingkup build ini).

    pabrik_socket: callable -> objek mirip socket UDP (untuk
    uji di lingkungan yang memblokir UDP); bawaan = socket asli."""
    kueri = buat_kueri(nama, tipe, id=id)
    buat = pabrik_socket or (
        lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    with buat() as s:
        s.settimeout(timeout)
        s.sendto(kueri.ke_wire(), (server, port))
        data, _ = s.recvfrom(65535)
    jawab = Pesan.dari_wire(data)
    if jawab.id != id:
        raise GalatDNS(f"id tanggapan {jawab.id:#x} != kueri {id:#x}")
    return jawab
