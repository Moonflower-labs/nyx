# 21    FTP
# 22    SSH
# 23    Telnet
# 25    SMTP
# 53    DNS
# 80    HTTP
# 110   POP3
# 143   IMAP
# 443   HTTPS
# 445   SMB
# 3306  MySQL
# 3389  RDP
# 5432  PostgreSQL
# 6379  Redis
# 8080  HTTP alt
# 8443  HTTPS alt


NAMED_PORTS: dict[str, list[int]] = {
    "common": [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443],
    "full": list(range(1, 65536)),
}


def parse_ports(expr: str) -> list[int]:
    """Parse a port expression into a sorted list of ints.

    Accepts: 'common', 'full', '80', '80,443', '1-1024', or combinations.
    """
    if expr in NAMED_PORTS:
        return NAMED_PORTS[expr]

    ports: set[int] = set()

    for part in expr.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", maxsplit=1)
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))

    invalid = [p for p in ports if not 1 <= p <= 65535]
    if invalid:
        raise ValueError(f"invalid ports: {invalid}")

    return sorted(ports)
