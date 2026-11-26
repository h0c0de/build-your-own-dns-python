"""Irisan 2 — diferensial pesan penuh melawan dnspython 2.9.2.

Jalankan: ../dns-ref/venv/bin/python uji_irisan2.py
"""
import sys

sys.path.insert(0, ".")

import dns.message
import dns.rrset

from dnsku import (A, AAAA, CNAME, MX, NS, SOA, SRV, TXT, Pesan, Rekod)

lulus = 0


def cek(kondisi, pesan):
    global lulus
    assert kondisi, pesan
    lulus += 1


def bersih(nama):
    return nama.rstrip(".")


SOA_SAYA = {"mname": "ns1.example.com", "rname": "hostmaster.example.com",
            "serial": 2026010101, "refresh": 7200, "retry": 3600,
            "expire": 1209600, "minimum": 300}

PESANKU = Pesan(id=0xBEEF, qr=True, aa=True, rd=True, ra=True)
PESANKU.pertanyaan.append(("example.com", MX, 1))
PESANKU.jawaban = [
    Rekod("example.com", MX, (10, "mail.example.com"), ttl=3600),
    Rekod("mail.example.com", A, "93.184.216.34", ttl=3600),
    Rekod("example.com", NS, "ns1.example.com", ttl=3600),
    Rekod("www.example.com", CNAME, "example.com", ttl=60),
    Rekod("example.com", SOA, SOA_SAYA, ttl=3600),
    Rekod("example.com", TXT, [b"v=spf1 -all", b"halo"], ttl=300),
    Rekod("_sip._tcp.example.com", SRV, (10, 60, 5060, "sip.example.com"),
          ttl=300),
    Rekod("example.com", AAAA, "2606:2800:21f:cb07:6820:80da:af6b:8b2c",
          ttl=3600),
]

wireku = PESANKU.ke_wire()
cek(b"\xc0\x0c" in wireku,
    "penulisku memancarkan pointer ke nama pertanyaan (offset 12)")

# --- dnspython membaca wire-KU ---------------------------------------
mereka = dns.message.from_wire(wireku)
cek(mereka.id == 0xBEEF and mereka.rcode() == 0, "mereka: header cocok")
cek(len(mereka.answer) == 8, "mereka: 8 rrset terbaca")
isi = {}
for rrset in mereka.answer:
    for r in rrset:
        isi[(bersih(rrset.name.to_text()), rrset.rdtype)] = (rrset.ttl, r)
cek(isi[("example.com", MX)][1].preference == 10
    and bersih(isi[("example.com", MX)][1].exchange.to_text())
    == "mail.example.com", "mereka: MX cocok")
cek(isi[("mail.example.com", A)][1].address == "93.184.216.34",
    "mereka: A cocok")
cek(isi[("www.example.com", CNAME)][0] == 60, "mereka: TTL CNAME 60")
soa = isi[("example.com", SOA)][1]
cek(soa.serial == 2026010101
    and bersih(soa.mname.to_text()) == "ns1.example.com",
    "mereka: SOA cocok")
cek(list(isi[("example.com", TXT)][1].strings) == [b"v=spf1 -all", b"halo"],
    "mereka: TXT dua string cocok")
srv = isi[("_sip._tcp.example.com", SRV)][1]
cek((srv.priority, srv.weight, srv.port) == (10, 60, 5060),
    "mereka: SRV cocok")
cek(isi[("example.com", AAAA)][1].address
    == "2606:2800:21f:cb07:6820:80da:af6b:8b2c", "mereka: AAAA cocok")

# --- AKU membaca wire MEREKA ------------------------------------------
kueri = dns.message.make_query("example.com", "MX")
resp = dns.message.make_response(kueri)
resp.answer.append(dns.rrset.from_text(
    "example.com.", 3600, "IN", "MX", "10 mail.example.com."))
resp.answer.append(dns.rrset.from_text(
    "mail.example.com.", 3600, "IN", "A", "93.184.216.34"))
resp.answer.append(dns.rrset.from_text(
    "example.com.", 3600, "IN", "SOA",
    "ns1.example.com. hostmaster.example.com. "
    "2026010101 7200 3600 1209600 300"))
resp.answer.append(dns.rrset.from_text(
    "example.com.", 300, "IN", "TXT", '"v=spf1 -all" "halo"'))
punyaku = Pesan.dari_wire(resp.to_wire())
cek(punyaku.id == kueri.id and punyaku.qr, "aku: header tanggapan cocok")
cek(punyaku.pertanyaan == [("example.com", MX, 1)], "aku: pertanyaan")
by = {(r.nama, r.tipe): r for r in punyaku.jawaban}
cek(by[("example.com", MX)].rdata == (10, "mail.example.com")
    and by[("example.com", MX)].ttl == 3600, "aku: MX + TTL")
cek(by[("mail.example.com", A)].rdata == "93.184.216.34", "aku: A")
cek(by[("example.com", SOA)].rdata == SOA_SAYA, "aku: SOA utuh")
cek(by[("example.com", TXT)].rdata == [b"v=spf1 -all", b"halo"],
    "aku: TXT")

# Tulis ulang pesan hasil bacaan mereka -> dnspython tetap membaca sama
ulang = dns.message.from_wire(punyaku.ke_wire())
cek(len(ulang.answer) == 4, "aku->tulis ulang->mereka: 4 rrset")

print(f"irisan 2: {lulus} cek lulus")
