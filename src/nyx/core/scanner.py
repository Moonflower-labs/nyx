from concurrent.futures import ThreadPoolExecutor
import socket
import errno
import ssl

from nyx.core.output import Result


SERVICES: dict[int, str] = {
    21:   "ftp",
    22:   "ssh",
    23:   "telnet",
    25:   "smtp",
    53:   "dns",
    80:   "http",
    110:  "pop3",
    143:  "imap",
    443:  "https",
    445:  "smb",
    3306: "mysql",
    3389: "rdp",
    5432: "postgres",
    6379: "redis",
    8080: "http-alt",
    8443: "https-alt",
}


# ports that need an HTTP HEAD probe
_HTTP_PORTS = {80, 8080, 8443, 443}


def scan_port(host: str, port: int, timeout: float = 1.0) -> Result:
    """TCP connect scan a single port. Returns a Result."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        code = s.connect_ex((host, port))

    if code == 0:
        state = "open"
    elif code in (errno.ECONNREFUSED, errno.ECONNRESET):
        state = "closed"
    else:
        state = "filtered"

    return Result(
        host=host,
        port=port,
        state=state,
        service=SERVICES.get(port, "unknown"),
    )


def scan_host(
    host: str,
    ports: list[int],
    timeout: float = 1.0,
    max_workers: int = 100,
) -> list[Result]:
    """Scan multiple ports on a host concurrently. Returns only open results."""
    def _scan(port): return scan_port(host=host, port=port, timeout=timeout)

    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        results = list(ex.map(_scan, ports))

    return [r for r in results if r.state == "open"]


def grab_banner(host: str, port: int, timeout: float = 2.0) -> str | None:
    """Attempt to grab a service banner from an open port."""
    try:
        if port in _HTTP_PORTS:
            return _grab_http_banner(host, port, timeout)
        else:
            return _grab_raw_banner(host, port, timeout)
    except Exception:
        return None


def _grab_raw_banner(host: str, port: int, timeout: float) -> str | None:
    """Read the banner a service sends unprompted on connect."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect((host, port))
        try:
            data = s.recv(1024)
            return data.decode(errors="replace").strip() or None
        except socket.timeout:
            return None


def _grab_http_banner(host: str, port: int, timeout: float) -> str | None:
    """Send a HEAD request and return the Server header."""
    try:
        if port in (443, 8443):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            raw = socket.create_connection((host, port), timeout=timeout)
            s = ctx.wrap_socket(raw, server_hostname=host)
        else:
            s = socket.create_connection((host, port), timeout=timeout)

        with s:
            s.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
            response = b""
            while True:
                chunk = s.recv(1024)
                if not chunk:
                    break
                response += chunk

        for line in response.decode(errors="replace").splitlines():
            if line.lower().startswith("server:"):
                return line.split(":", 1)[1].strip()
        # fallback — return the status line
        first = response.decode(errors="replace").splitlines()[0]
        return first.strip() or None

    except Exception:
        return None
