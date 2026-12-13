"""Maakt synthetische pcap-bestanden met echte tijdstempels (zonder scapy).

Elk scenario: een scanner stuurt SYN's naar 10.0.0.5; gesloten poorten antwoorden
met RST/ACK (zoals een echte server). Daarnaast normaal achtergrondverkeer:
volledige TCP-handshakes van clients naar poort 80/443, elke ~10 minuten.
Gebruik: python maak_pcap.py <uitvoermap>
"""
import random, struct, sys, os

DOEL = "10.0.0.5"
SCANNER = "203.0.113.50"
START = 1793491200  # 2026-11-01 00:00:00 UTC
OPEN = {80, 443}

def ip2b(ip): return bytes(int(x) for x in ip.split("."))

def csum(data):
    if len(data) % 2: data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16: s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

IPID = [1]
def pakket(src, dst, sport, dport, flags, seq=0, ack=0):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 64240, 0, 0)
    pseudo = ip2b(src) + ip2b(dst) + struct.pack("!BBH", 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", csum(pseudo + tcp)) + tcp[18:]
    IPID[0] = (IPID[0] + 1) & 0xFFFF
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), IPID[0], 0x4000, 64, 6, 0, ip2b(src), ip2b(dst))
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    eth = b"\x02\0\0\0\0\x02" + b"\x02\0\0\0\0\x01" + b"\x08\x00"
    return eth + ip + tcp

SYN, ACK, RST, FIN, PSH = 0x02, 0x10, 0x04, 0x01, 0x08

def probe(t, src, dport, out):
    sp = random.randint(40000, 60000); seq = random.getrandbits(32)
    out.append((t, pakket(src, DOEL, sp, dport, SYN, seq)))
    if dport in OPEN:
        out.append((t + 0.0004, pakket(DOEL, src, dport, sp, SYN | ACK, 777, seq + 1)))
        out.append((t + 0.0008, pakket(src, DOEL, sp, dport, RST, seq + 1)))
    else:
        out.append((t + 0.0004, pakket(DOEL, src, dport, sp, RST | ACK, 0, seq + 1)))

def handshake(t, src, dport, out):
    sp = random.randint(40000, 60000); c = random.getrandbits(32); s = random.getrandbits(32)
    out += [(t, pakket(src, DOEL, sp, dport, SYN, c)),
            (t + .001, pakket(DOEL, src, dport, sp, SYN | ACK, s, c + 1)),
            (t + .002, pakket(src, DOEL, sp, dport, ACK, c + 1, s + 1)),
            (t + .050, pakket(src, DOEL, sp, dport, FIN | ACK, c + 1, s + 1)),
            (t + .051, pakket(DOEL, src, dport, sp, FIN | ACK, s + 1, c + 2)),
            (t + .052, pakket(src, DOEL, sp, dport, ACK, c + 2, s + 2))]

def achtergrond(duur, out):
    t = START
    while t < START + duur:
        handshake(t, "198.51.100.%d" % random.randint(10, 60), random.choice([80, 443]), out)
        t += random.uniform(300, 900)

def poorten(n):
    p = [p for p in range(1, 65536) if p not in OPEN]
    return random.sample(p, n)

def scenario(naam):
    random.seed(naam); out = []
    if naam == "a_snel_1000_in_10s":
        for i, p in enumerate(poorten(1000)): probe(START + 3600 + i * 0.01, SCANNER, p, out)
        duur = 2 * 3600
    elif naam == "b_1_per_uur_30":
        for i, p in enumerate(poorten(30)): probe(START + 3600 + i * 3600, SCANNER, p, out)
        duur = 32 * 3600
    elif naam == "c_1_per_6uur_30":
        for i, p in enumerate(poorten(30)): probe(START + 3600 + i * 6 * 3600, SCANNER, p, out)
        duur = 30 * 6 * 3600 + 7200
    elif naam == "d_nmap_T0_100":
        for i, p in enumerate(poorten(100)): probe(START + 3600 + i * 300, SCANNER, p, out)
        duur = 3600 + 100 * 300 + 3600
    elif naam == "e_verspreid_25ip":
        for i, p in enumerate(poorten(100)):
            probe(START + 3600 + i * 900, "203.0.113.%d" % (100 + i % 25), p, out)
        duur = 3600 + 100 * 900 + 3600
    elif naam == "z_alleen_achtergrond":
        duur = 7 * 86400
    achtergrond(duur, out)
    out.sort(key=lambda x: x[0])
    return out

NAMEN = ["a_snel_1000_in_10s", "b_1_per_uur_30", "c_1_per_6uur_30",
         "d_nmap_T0_100", "e_verspreid_25ip", "z_alleen_achtergrond"]

def schrijf(pad, pk):
    with open(pad, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for t, d in pk:
            s = int(t); us = int(round((t - s) * 1e6))
            if us >= 1000000: s, us = s + 1, us - 1000000
            f.write(struct.pack("<IIII", s, us, len(d), len(d)) + d)

if __name__ == "__main__":
    uit = sys.argv[1] if len(sys.argv) > 1 else "pcap"
    os.makedirs(uit, exist_ok=True)
    for n in NAMEN:
        pk = scenario(n); schrijf(os.path.join(uit, n + ".pcap"), pk)
        print(f"{n}.pcap  {len(pk)} pakketten  {(pk[-1][0]-pk[0][0])/3600:.1f} uur")
