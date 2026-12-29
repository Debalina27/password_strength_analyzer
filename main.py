"""Command-line interface for the password strength analyzer."""

import argparse
import getpass
import os
import sys

from analyzer import DESCRIPTION, LEVELS, Report, analyze
from breach import breach_count
from generator import MIN_LENGTH, generate_password

COLORS = {"Very weak": "31", "Weak": "31", "Medium": "33", "Strong": "32", "Very strong": "32"}


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Estimate how hard a password is to guess. The password is never "
                    "stored or shown, and is not accepted as an argument because that "
                    "would leave it in your shell history.")
    parser.add_argument("--personal", nargs="+", default=[], metavar="INFO",
                        help="names, birthdays etc. that should not appear in the password")
    parser.add_argument("--check-breach", action="store_true",
                        help="also look it up in Have I Been Pwned (sends 5 characters of its hash)")
    parser.add_argument("--generate", nargs="?", type=int, const=16, metavar="LENGTH",
                        help="print a random password instead (default length: 16)")
    args = parser.parse_args(argv)
    if args.generate is not None and args.generate < MIN_LENGTH:
        parser.error(f"--generate needs a length of at least {MIN_LENGTH}")
    return args


def read_password() -> str:
    if sys.stdin.isatty():
        return getpass.getpass("Enter password (hidden): ")
    return sys.stdin.readline().rstrip("\r\n")


def render(report: Report, color: bool = False) -> str:
    label = report.strength
    filled = len(LEVELS) - [name for _, name in LEVELS].index(label)
    bar = "#" * filled + "-" * (len(LEVELS) - filled)
    if color:
        label = f"\033[{COLORS[label]}m{label}\033[0m"
    lines = ["", f"Strength: [{bar}] {label}", f"Estimate: {report.bits:.0f} bits, {report.length} characters"]

    if report.breach_count:
        lines.append(f"Breaches: found {report.breach_count:,} times. Do not use this password.")
    elif report.breach_count == 0:
        lines.append("Breaches: not found in known breaches")

    if report.length:
        lines += ["", "Average time to crack:"]
        lines += [f"  {name}: {duration}" for name, duration in report.crack_times]
    if report.matches:
        # Positions only, so the password itself never appears on screen.
        lines += ["", "Guessable parts:"]
        lines += [f"  characters {m.start + 1}-{m.end}: {DESCRIPTION[m.kind]}" for m in report.matches]
    if report.suggestions:
        lines += ["", "Suggestions:"] + [f"  - {s}" for s in report.suggestions]
    return "\n".join(lines)


def main(argv=None) -> int:
    args = parse_args(argv)
    if args.generate is not None:
        print(generate_password(args.generate))
        return 0

    try:
        password = read_password()
    except (KeyboardInterrupt, EOFError):
        print("\nCancelled.", file=sys.stderr)
        return 130

    report = analyze(password, args.personal)
    if args.check_breach and password:
        try:
            report.breach_count = breach_count(password)
        except OSError as error:
            print(f"Breach check skipped, service unreachable: {error}", file=sys.stderr)
        if report.breach_count:
            report.strength = "Very weak"
            report.suggestions.insert(0, "This password has leaked. Change it everywhere you use it.")

    print(render(report, color=sys.stdout.isatty() and "NO_COLOR" not in os.environ))
    return 0


if __name__ == "__main__":
    sys.exit(main())
