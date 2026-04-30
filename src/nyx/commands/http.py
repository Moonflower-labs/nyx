import json
import socket
import ssl
import sys
import urllib.request
import urllib.error
from dataclasses import dataclass
from typing import Optional

from nyx.core.output import print_results_json


SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
]

DIM = "\033[90m"
GREEN = "\033[32m"
RED = "\033[31m"
YELLOW = "\033[33m"
CYAN = "\033[96m"
RESET = "\033[0m"


@dataclass
class HttpResult:
    url:              str
    status:           int
    reason:           str
    headers:          dict[str, str]
    redirect_chain:   list[str]
    tls:              Optional[dict]
    missing_security: list[str]


def _fetch(url: str, timeout: float, follow: bool) -> HttpResult:
    redirect_chain: list[str] = []
    current = url

    ctx = ssl.create_default_context()

    class RedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            redirect_chain.append(newurl)
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    opener = urllib.request.build_opener(
        RedirectHandler) if follow else urllib.request.build_opener()

    req = urllib.request.Request(
        current,
        headers={"User-Agent": "nyx/0.1 (security scanner)"},
    )

    try:
        with opener.open(req, timeout=timeout) as resp:
            status = resp.status
            reason = resp.reason
            headers = dict(resp.headers)
    except urllib.error.HTTPError as e:
        status = e.code
        reason = e.reason
        headers = dict(e.headers)
    except urllib.error.URLError as e:
        raise ValueError(f"could not reach '{url}': {e.reason}") from e

    # TLS info
    tls = None
    if current.startswith("https://"):
        try:
            hostname = current.split("//")[1].split("/")[0].split(":")[0]
            with socket.create_connection((hostname, 443), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cipher_info = ssock.cipher()
                    cert = ssock.getpeercert()
                    tls = {
                        "version":  ssock.version(),
                        "cipher":   cipher_info[0] if cipher_info else "unknown",
                        "subject": {k: v for x in cert["subject"] for k, v in x} if cert and "subject" in cert else {},
                        "expires":  cert.get("notAfter", "unknown") if cert else "unknown",
                    }
        except Exception:
            tls = None

    missing = [h for h in SECURITY_HEADERS if h not in {
        k.lower() for k in headers}]

    return HttpResult(
        url=current,
        status=status,
        reason=reason,
        headers={k.lower(): v for k, v in headers.items()},
        redirect_chain=redirect_chain,
        tls=tls,
        missing_security=missing,
    )


def _print_result(r: HttpResult) -> None:
    status_color = GREEN if r.status < 300 else YELLOW if r.status < 400 else RED

    print(f"\n  {DIM}url{RESET}     {r.url}")
    print(f"  {DIM}status{RESET}  {status_color}{r.status} {r.reason}{RESET}")

    if r.redirect_chain:
        print(f"  {DIM}redirects{RESET}")
        for hop in r.redirect_chain:
            print(f"    → {hop}")

    if r.tls:
        print(f"  {DIM}tls{RESET}     {r.tls['version']} / {r.tls['cipher']}")
        print(f"  {DIM}expires{RESET} {r.tls['expires']}")

    print(f"\n  {DIM}headers{RESET}")
    for k, v in sorted(r.headers.items()):
        print(f"    {CYAN}{k}{RESET}: {v}")

    if r.missing_security:
        print(f"\n  {DIM}missing security headers{RESET}")
        for h in r.missing_security:
            print(f"    {RED}✗{RESET} {h}")
    else:
        print(f"\n  {GREEN}✓{RESET} all security headers present")

    print()


def run(
    target: str,
    timeout: float = 10.0,
    output: str = "plain",
    follow: bool = True,
) -> None:
    if not target.startswith(("http://", "https://")):
        target = f"https://{target}"

    try:
        result = _fetch(target, timeout=timeout, follow=follow)
    except ValueError as e:
        print(f"\n  \033[31merror\033[0m  {e}\n")
        sys.exit(1)

    if output == "json":
        import dataclasses
        print(json.dumps(dataclasses.asdict(result), indent=2))
    else:
        _print_result(result)
