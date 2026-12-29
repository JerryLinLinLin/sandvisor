"""Write two offline Ethernet PCAPs. Run python3 generate.py <empty-output-dir>."""

import argparse
from ipaddress import IPv4Address
from pathlib import Path
from struct import pack, unpack

CLIENT = (IPv4Address("192.0.2.10").packed, 51000, bytes.fromhex("020000000001"))
SERVER = (IPv4Address("198.51.100.20").packed, 8080, bytes.fromhex("020000000002"))


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(unpack(f"!{len(data) // 2}H", data))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    return 65535 - total


def segment(number, sender, receiver, seq, ack, flags, payload=b""):
    source, sport, smac = sender
    destination, dport, dmac = receiver
    ethernet = dmac + smac + b"\x08\x00"
    tcp = pack("!HHIIBBH", sport, dport, seq, ack, 0x50, flags, 65535)
    pseudo = source + destination + pack("!BBH", 0, 6, 20 + len(payload))
    check = checksum(pseudo + tcp + bytes(4) + payload)
    tcp += pack("!HH", check, 0) + payload
    ip = pack("!BBHHHBB", 0x45, 0, 20 + len(tcp), number, 0x4000, 64, 6)
    check = checksum(ip + bytes(2) + source + destination)
    frame = ethernet + ip + pack("!H", check) + source + destination + tcp
    frame = frame.ljust(60, b"\0")
    # Frame 4 starts at midnight UTC on 2026-01-01. Space frames by 1 ms.
    sec, usec = divmod(1767225600000000 + (number - 4) * 1000, 1000000)
    return pack("<4I", sec, usec, len(frame), len(frame)) + frame


def capture(path):
    request = b"GET " + path + b" HTTP/1.1\r\nHost: art.example.test\r\nConnection: close\r\n\r\n"
    response = b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
    client_next = 101 + len(request)
    server_next = 201 + len(response)
    return b"".join([
        pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1),
        segment(1, CLIENT, SERVER, 100, 0, 0x02),
        segment(2, SERVER, CLIENT, 200, 101, 0x12),
        segment(3, CLIENT, SERVER, 101, 201, 0x10),
        segment(4, CLIENT, SERVER, 101, 201, 0x18, request),
        segment(5, SERVER, CLIENT, 201, client_next, 0x18, response),
        segment(6, SERVER, CLIENT, server_next, client_next, 0x11),
        segment(7, CLIENT, SERVER, client_next, server_next + 1, 0x11),
        segment(8, SERVER, CLIENT, server_next + 1, client_next + 1, 0x10),
    ])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    directory = parser.parse_args().directory
    directory.mkdir(parents=True, exist_ok=True)
    for name, path in [("positive", b"/paper-crane"), ("negative", b"/paper-plane")]:
        with (directory / f"{name}.pcap").open("xb") as output:
            output.write(capture(path))
