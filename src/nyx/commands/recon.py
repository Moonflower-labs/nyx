import json
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, asdict
from typing import Optional

import dns.resolver
import dns.exception

from nyx.core.network import resolve


DIM = "\033[90m"
GREEN = "\033[32m"
RED = "\033[31m"
CYAN = "\033[96m"
YELLOW = "\033[33m"
RESET = "\033[0m"

SUBDOMAINS = [
    "www", "mail", "smtp", "pop", "imap", "ftp", "sftp", "ssh",
    "api", "dev", "staging", "stage", "test", "demo", "beta",
    "admin", "portal", "dashboard", "app", "apps", "web",
    "vpn", "remote", "git", "gitlab", "github", "ci", "jenkins",
    "db", "database", "mysql", "postgres", "redis", "mongo",
    "cdn", "static", "assets", "media", "files", "upload",
    "ns1", "ns2", "mx", "mx1", "mx2", "autodiscover", "webmail",
    "shop", "store", "blog", "forum", "support", "help", "docs",
    "monitor", "status", "health", "metrics", "grafana", "kibana",
]


@dataclass
class ReconResult:
    domain:     str
    ip:         Optional[str] = None
    dns:        Optional[dict[str, list[str]]] = None
    subdomains: Optional[list[dict]] = None
    whois:      Optional[dict] = None


def _dns_records(domain: str) -> dict[str, list[str]]:
    records: dict[str, list[str]] = {}
    resolver = dns.resolver.Resolver()

    for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
        try:
            answers = resolver.resolve(domain, rtype)
            if rtype == "MX":
                records[rtype] = [
                    f"{r.preference} {r.exchange}" for r in answers]
            elif rtype == "TXT":
                records[rtype] = [b"".join(r.strings).decode()
                                  for r in answers]
            else:
                records[rtype] = [r.address if hasattr(
                    r, "address") else str(r) for r in answers]
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.DNSException):
            pass

    return records


def _resolve_subdomain(sub: str, domain: str) -> Optional[dict]:
    host = f"{sub}.{domain}"
    try:
        ip = socket.gethostbyname(host)
        return {"subdomain": host, "ip": ip}
    except socket.gaierror:
        return None


def _brute_subdomains(domain: str, max_workers: int) -> list[dict]:
    found = []
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = {ex.submit(_resolve_subdomain, sub, domain)                   : sub for sub in SUBDOMAINS}
        for future in as_completed(futures):
            result = future.result()
            if result:
                found.append(result)
    return sorted(found, key=lambda x: x["subdomain"])


def _print_result(r: ReconResult) -> None:
    print(f"\n  {DIM}domain{RESET}  {r.domain}")
    if r.ip:
        print(f"  {DIM}ip{RESET}      {r.ip}")

    if r.dns:
        print(f"\n  {DIM}dns records{RESET}")
        for rtype, values in r.dns.items():
            for v in values:
                print(f"    {CYAN}{rtype:<8}{RESET} {v}")

    if r.subdomains:
        print(f"\n  {DIM}subdomains ({len(r.subdomains)} found){RESET}")
        for s in r.subdomains:
            print(
                f"    {GREEN}✓{RESET} {s['subdomain']:<40} {DIM}{s['ip']}{RESET}")
    elif r.subdomains is not None:
        print(f"\n  {DIM}subdomains{RESET}  {RED}none found{RESET}")

    print()


def run(
    target: str,
    concurrency: int = 50,
    output: str = "plain",
    subdomains: bool = True,
) -> None:
    domain = target.replace(
        "https://", "").replace("http://", "").split("/")[0]

    result = ReconResult(domain=domain)

    try:
        result.ip = resolve(domain)
    except ValueError as e:
        print(f"\n  \033[31merror\033[0m  {e}\n")
        sys.exit(1)

    if output == "plain":
        print(f"\n  {DIM}resolving{RESET} {domain}...", flush=True)

    result.dns = _dns_records(domain)

    if subdomains:
        if output == "plain":
            print(
                f"  {DIM}brute-forcing subdomains ({len(SUBDOMAINS)} wordlist)...{RESET}", flush=True)
        result.subdomains = _brute_subdomains(domain, max_workers=concurrency)

    if output == "json":
        print(json.dumps(asdict(result), indent=2))
    else:
        _print_result(result)
