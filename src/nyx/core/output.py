import json
from dataclasses import dataclass, asdict
from typing import Optional

GREEN = "\033[32m"
RED = "\033[31m"
YELLOW = "\033[33m"
DIM = "\033[90m"
RESET = "\033[0m"

STATE_COLORS = {
    "open":     GREEN,
    "closed":   RED,
    "filtered": YELLOW,
}


@dataclass
class Result:
    host:    str
    port:    int
    state:   str
    service: Optional[str] = None
    banner:  Optional[str] = None


def print_result(result: Result) -> None:
    """Print a single result line to the terminal."""
    color = STATE_COLORS.get(result.state, DIM)
    service = f" {DIM}({result.service}){RESET}" if result.service else ""
    banner = f" {DIM}› {result.banner}{RESET}" if result.banner else ""

    print(f"  {color}{result.state:<10}{RESET} {result.port:<6}{service}{banner}")


def print_results_json(results: list[Result]) -> None:
    """Print all results as a JSON array."""
    print(json.dumps([asdict(r) for r in results], indent=2))
