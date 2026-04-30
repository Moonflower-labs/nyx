import argparse
import sys

from nyx.commands import scan, http, recon


class NyxHelpFormatter(argparse.HelpFormatter):
    def format_help(self):
        lines = [
            "",
            "  \033[35mnyx\033[0m \033[90m—\033[0m modular security toolkit",
            "",
            "  \033[90musage\033[0m",
            "    nyx \033[35m<command>\033[0m \033[90m<target>\033[0m [options]",
            "",
            "  \033[90mcommands\033[0m",
            "    \033[97mscan\033[0m      port and service scanning",
            "    \033[97mhttp\033[0m      HTTP inspection and response analysis",
            "    \033[97mrecon\033[0m     subdomain enumeration and info gathering",
            "",
            "  \033[90mflags\033[0m",
            "    \033[94m-h, --help\033[0m  show this help message",
            "",
            "  \033[90mexamples\033[0m",
            "    \033[32mnyx scan example.com\033[0m",
            "    \033[32mnyx scan example.com --ports 1-1024 --banners\033[0m",
            "    \033[32msudo nyx scan example.com --stealth\033[0m",
            "    \033[32mnyx http https://example.com\033[0m",
            "    \033[32mnyx recon example.com --no-subdomains\033[0m",
            "",
        ]
        return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        prog="nyx",
        formatter_class=NyxHelpFormatter,
        add_help=False,
    )
    parser.add_argument("-h", "--help", action="help")

    subparsers = parser.add_subparsers(dest="command")

    # --- scan ---
    sp = subparsers.add_parser("scan", add_help=True)
    sp.add_argument("target")
    sp.add_argument("-p", "--ports",       default="common",
                    help="Ports: '80', '1-1024', '80,443', 'common', 'full'")
    sp.add_argument("-t", "--timeout",     default=1.0,      type=float,
                    help="Per-port timeout in seconds (default: 1.0)")
    sp.add_argument("-c", "--concurrency", default=100,
                    type=int,   help="Concurrent threads (default: 100)")
    sp.add_argument("-o", "--output",      default="plain",
                    choices=["plain", "json"])
    sp.add_argument("--show-all",          action="store_true",
                    help="Show closed and filtered ports too")
    sp.add_argument("--banners",           action="store_true",
                    help="Grab service banners from open ports")
    sp.add_argument("--stealth",           action="store_true",
                    help="SYN scan — never completes handshake (requires root)")

    # --- http ---
    hp = subparsers.add_parser("http", add_help=True)
    hp.add_argument("target")
    hp.add_argument("-t", "--timeout",  default=10.0,    type=float,
                    help="Request timeout in seconds (default: 10)")
    hp.add_argument("-o", "--output",   default="plain",
                    choices=["plain", "json"])
    hp.add_argument("--no-follow",      action="store_true",
                    help="Do not follow redirects")

    # --- recon ---
    rp = subparsers.add_parser("recon", add_help=True)
    rp.add_argument("target")
    rp.add_argument("-c", "--concurrency", default=50,
                    type=int,   help="Concurrent threads (default: 50)")
    rp.add_argument("-o", "--output",      default="plain",
                    choices=["plain", "json"])
    rp.add_argument("--no-subdomains",     action="store_true",
                    help="Skip subdomain enumeration")

    if len(sys.argv) == 1:
        parser.print_help()
        sys.exit(0)

    args = parser.parse_args()

    if args.command == "scan":
        scan.run(
            target=args.target,
            ports=args.ports,
            timeout=args.timeout,
            concurrency=args.concurrency,
            output=args.output,
            show_all=args.show_all,
            banners=args.banners,
            stealth=args.stealth,
        )
    elif args.command == "http":
        http.run(
            target=args.target,
            timeout=args.timeout,
            output=args.output,
            follow=not args.no_follow,
        )
    elif args.command == "recon":
        recon.run(
            target=args.target,
            concurrency=args.concurrency,
            output=args.output,
            subdomains=not args.no_subdomains,
        )
    else:
        parser.print_help()
        sys.exit(1)
