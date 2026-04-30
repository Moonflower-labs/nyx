import sys
from concurrent.futures import ThreadPoolExecutor

from nyx.core.network import resolve, expand_cidr
from nyx.core.utils import parse_ports
from nyx.core.scanner import scan_host, scan_port, grab_banner
from nyx.core.syn import syn_scan_port, check_root
from nyx.core.output import print_result, print_results_json, Result


def run(
    target: str,
    ports: str = "common",
    timeout: float = 1.0,
    concurrency: int = 100,
    output: str = "plain",
    show_all: bool = False,
    banners: bool = False,
    stealth: bool = False,
) -> None:
    if stealth and not check_root():
        print(
            "\n  \033[31merror\033[0m  stealth scan requires root — run with sudo\n")
        sys.exit(1)

    try:
        port_list = parse_ports(ports)
    except ValueError as e:
        print(f"\n  \033[31merror\033[0m  {e}\n")
        sys.exit(1)

    hosts = expand_cidr(target) if "/" in target else [target]
    all_results = []

    for host in hosts:
        try:
            ip = resolve(host)
        except ValueError as e:
            print(f"\n  \033[31merror\033[0m  {e}\n")
            sys.exit(1)

        mode = "syn/stealth" if stealth else "tcp connect"
        if output == "plain":
            print(
                f"\n  \033[90mscanning\033[0m {host} ({ip}) — {len(port_list)} ports [{mode}]\n")

        if stealth:
            def _syn(port): return syn_scan_port(
                dst_ip=ip, dst_port=port, timeout=timeout)
            with ThreadPoolExecutor(max_workers=concurrency) as ex:
                results = list(ex.map(_syn, port_list))
            if not show_all:
                results = [r for r in results if r.state == "open"]
        elif show_all:
            def _scan(port): return scan_port(
                host=ip, port=port, timeout=timeout)
            with ThreadPoolExecutor(max_workers=concurrency) as ex:
                results = list(ex.map(_scan, port_list))
        else:
            results = scan_host(
                ip, port_list, timeout=timeout, max_workers=concurrency)

        if banners:
            for r in results:
                if r.state == "open":
                    r.banner = grab_banner(ip, r.port, timeout=timeout)

        if not results:
            if output == "plain":
                print("  \033[90mno open ports found\033[0m\n")
            continue

        if output == "plain":
            for r in results:
                print_result(r)
            print()
        else:
            all_results.extend(results)

    if output == "json":
        print_results_json(all_results)
