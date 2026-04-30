import ipaddress
import socket


def resolve(host: str) -> str:
    """Resolve a hostname to an IPv4 address."""
    try:
        results = socket.getaddrinfo(host, None, socket.AF_INET)
        addr = results[0][4][0]
        return str(addr)
    except socket.gaierror as e:
        raise ValueError(f"could not resolve '{host}': {e}") from e


def is_valid_ip(host: str) -> bool:
    """Check if a string is a valid IPv4 address."""
    try:
        ipaddress.IPv4Address(host)
        return True
    except ipaddress.AddressValueError:
        return False


def expand_cidr(cidr: str) -> list[str]:
    """Expand a CIDR block into a list of usable host IPs."""
    try:
        network = ipaddress.IPv4Network(cidr, strict=False)
        return [str(ip) for ip in network.hosts()]
    except ValueError as e:
        raise ValueError(f"invalid CIDR '{cidr}': {e}") from e
