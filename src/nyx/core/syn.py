import os
import sys
import socket
import struct
import random
from typing import Optional

from nyx.core.output import Result
from nyx.core.scanner import SERVICES


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def _build_tcp_syn(src_ip: str, dst_ip: str, dst_port: int, src_port: int) -> bytes:
    # TCP header fields
    seq = random.randint(0, 2**32 - 1)
    offset = 5  # data offset (5 * 4 = 20 bytes)
    flags = 0x02  # SYN
    window = socket.htons(65535)
    urgptr = 0
    chksum = 0

    tcp_header = struct.pack(
        "!HHIIBBHHH",
        src_port, dst_port,
        seq, 0,
        (offset << 4), flags,
        window, chksum, urgptr,
    )

    # pseudo header for checksum
    pseudo = struct.pack(
        "!4s4sBBH",
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
        0, socket.IPPROTO_TCP,
        len(tcp_header),
    )
    chksum = _checksum(pseudo + tcp_header)

    tcp_header = struct.pack(
        "!HHIIBBHHH",
        src_port, dst_port,
        seq, 0,
        (offset << 4), flags,
        window, chksum, urgptr,
    )
    return tcp_header


def _build_ip_header(src_ip: str, dst_ip: str, tcp_len: int) -> bytes:
    version = 4
    ihl = 5
    tos = 0
    total_len = 20 + tcp_len
    pkt_id = random.randint(0, 65535)
    frag_off = 0
    ttl = 64
    protocol = socket.IPPROTO_TCP
    chksum = 0
    src = socket.inet_aton(src_ip)
    dst = socket.inet_aton(dst_ip)

    ver_ihl = (version << 4) + ihl

    if sys.platform == "darwin":
        # macOS expects total_len and frag_off in host byte order
        header = struct.pack(
            "BBHHHBBH4s4s",
            ver_ihl, tos, total_len,
            pkt_id, frag_off,
            ttl, protocol, chksum,
            src, dst,
        )
    else:
        header = struct.pack(
            "!BBHHHBBH4s4s",
            ver_ihl, tos, total_len,
            pkt_id, frag_off,
            ttl, protocol, chksum,
            src, dst,
        )

    return header


def _get_src_ip(dst_ip: str) -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((dst_ip, 80))
        return s.getsockname()[0]


def syn_scan_port(dst_ip: str, dst_port: int, timeout: float = 2.0) -> Result:
    """Send a SYN packet and listen for SYN-ACK (open) or RST (closed)."""
    src_ip = _get_src_ip(dst_ip)
    src_port = random.randint(1024, 65535)

    tcp = _build_tcp_syn(src_ip, dst_ip, dst_port, src_port)
    ip = _build_ip_header(src_ip, dst_ip, len(tcp))

    # raw send socket
    send_sock = socket.socket(
        socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    send_sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)

    # raw receive socket — captures all TCP
    recv_sock = socket.socket(
        socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    recv_sock.settimeout(timeout)

    state = "filtered"

    try:
        send_sock.sendto(ip + tcp, (dst_ip, 0))

        while True:
            try:
                data, addr = recv_sock.recvfrom(65535)
            except socket.timeout:
                break

            if addr[0] != dst_ip:
                continue

            # parse IP header to get its length
            ip_ihl = (data[0] & 0x0F) * 4
            tcp_seg = data[ip_ihl:]

            if len(tcp_seg) < 14:
                continue

            r_sport, r_dport = struct.unpack("!HH", tcp_seg[0:4])
            flags = tcp_seg[13]

            if r_sport != dst_port or r_dport != src_port:
                continue

            if flags & 0x12 == 0x12:   # SYN-ACK
                state = "open"
                # send RST to close cleanly without completing handshake
                rst_tcp = _build_rst(
                    src_ip, dst_ip, src_port, dst_port, tcp_seg)
                send_sock.sendto(_build_ip_header(
                    src_ip, dst_ip, len(rst_tcp)) + rst_tcp, (dst_ip, 0))
            elif flags & 0x04:          # RST
                state = "closed"

            break
    finally:
        send_sock.close()
        recv_sock.close()

    return Result(
        host=dst_ip,
        port=dst_port,
        state=state,
        service=SERVICES.get(dst_port, "unknown"),
    )


def _build_rst(src_ip: str, dst_ip: str, src_port: int, dst_port: int, tcp_seg: bytes) -> bytes:
    ack_num = struct.unpack("!I", tcp_seg[4:8])[0] + 1
    offset = 5
    flags = 0x04  # RST
    window = 0
    urgptr = 0
    chksum = 0

    tcp_header = struct.pack(
        "!HHIIBBHHH",
        src_port, dst_port,
        0, ack_num,
        (offset << 4), flags,
        window, chksum, urgptr,
    )

    pseudo = struct.pack(
        "!4s4sBBH",
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
        0, socket.IPPROTO_TCP,
        len(tcp_header),
    )
    chksum = _checksum(pseudo + tcp_header)

    return struct.pack(
        "!HHIIBBHHH",
        src_port, dst_port,
        0, ack_num,
        (offset << 4), flags,
        window, chksum, urgptr,
    )


def check_root() -> bool:
    return os.geteuid() == 0
