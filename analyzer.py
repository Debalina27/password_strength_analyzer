"""Password strength analysis based on how attackers actually guess.

Instead of ticking boxes ("has a capital, has a digit"), the password is split
into the cheapest sequence of guessable pieces: common passwords, dictionary
words, keyboard runs, sequences, repeats, dates, and random characters for
whatever is left. The cost of that split, in bits, is the strength estimate.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from datetime import date
from functools import lru_cache
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"
MIN_LENGTH = 8
MAX_ANALYZED = 128  # longer input is truncated; it is far past "Very strong"

# (minimum bits, label), strongest first
LEVELS = [(80, "Very strong"), (60, "Strong"), (45, "Medium"), (30, "Weak"), (0, "Very weak")]

ATTACKS = [
    ("Online, rate limited (100/hour)", 100 / 3600),
    ("Offline, slow hash such as bcrypt (10 thousand/s)", 1e4),
    ("Offline, fast hash such as MD5 (100 billion/s)", 1e11),
]

KEYBOARD_RUNS = (
    "1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm", "!@#$%^&*()",
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm", "qazwsxedcrfvtgbyhnujm",
)

# "1" and "!" can stand for either i or l, so two variants are tried.
_LEET = {"4": "a", "@": "a", "3": "e", "0": "o", "5": "s", "$": "s", "7": "t"}
LEET_TABLES = tuple(str.maketrans({**_LEET, "1": c, "!": c}) for c in "il")

ADVICE = {
    "password": "Avoid common passwords. Swapping letters for symbols (p@ssw0rd) barely helps.",
    "personal": "Leave out names, birthdays and other details people can look up.",
    "word": "A single word plus extras is easy to guess. Use five or more unrelated random words.",
    "keyboard": "Avoid keyboard runs such as qwerty or 1qaz.",
    "sequence": "Avoid sequences such as abcd or 1234.",
    "repeat": "Avoid repeated characters or blocks.",
    "date": "Avoid dates and years.",
}
DESCRIPTION = {
    "password": "common password",
    "personal": "personal information",
    "word": "dictionary word or name",
    "keyboard": "keyboard run",
    "sequence": "sequence",
    "repeat": "repeated pattern",
    "date": "date or year",
}


@dataclass(frozen=True)
class Match:
    """A guessable piece covering password[start:end]."""

    kind: str
    start: int
    end: int
    bits: float


@dataclass
class Report:
    strength: str
    bits: float
    length: int
    matches: list[Match] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)
    breach_count: int | None = None  # None means "not checked"

    @property
    def crack_times(self) -> list[tuple[str, str]]:
        """Average time to guess the password under each attack."""
        if self.breach_count:
            return [(name, "almost instantly (already leaked)") for name, _ in ATTACKS]
        return [(name, format_duration(2 ** (self.bits - 1) / rate)) for name, rate in ATTACKS]


@lru_cache(maxsize=None)
def _load_ranks(filename: str) -> dict[str, int]:
    lines = (DATA_DIR / filename).read_text(encoding="utf-8").splitlines()
    return {word: rank for rank, word in enumerate(lines, 1)}


def _pool_size(password: str) -> int:
    """Size of the character set a brute-force attack would have to cover."""
    pool = 0
    pool += 26 if re.search(r"[a-z]", password) else 0
    pool += 26 if re.search(r"[A-Z]", password) else 0
    pool += 10 if re.search(r"[0-9]", password) else 0
    pool += 33 if re.search(r"[ -/:-@\[-`{-~]", password) else 0
    pool += 100 if re.search(r"[^ -~]", password) else 0
    return pool


def _case_bits(token: str) -> float:
    upper = sum(c.isupper() for c in token)
    lower = sum(c.islower() for c in token)
    if upper == 0:
        return 0.0
    if lower == 0 or (upper == 1 and token[0].isupper()):
        return 1.0
    return math.log2(sum(math.comb(upper + lower, k) for k in range(1, min(upper, lower) + 1))) + 1


def _dictionary_matches(password: str, personal: dict[str, int]) -> list[Match]:
    sources = [
        ("password", _load_ranks("common_passwords.txt")),
        ("word", _load_ranks("common_words.txt")),
        ("personal", personal),
    ]
    longest = max(len(w) for _, ranks in sources for w in ranks)
    lowered = "".join(c.lower() if len(c.lower()) == 1 else c for c in password)
    variants = [lowered] + [lowered.translate(table) for table in LEET_TABLES]
    matches = []
    for start in range(len(password)):
        for end in range(start + 3, min(len(password), start + longest) + 1):
            token, plain = password[start:end], lowered[start:end]
            for variant in variants:
                word = variant[start:end]
                leet_bits = sum(a != b for a, b in zip(word, plain))
                for candidate, reverse_bits in ((word, 0), (word[::-1], 1)):
                    for kind, ranks in sources:
                        rank = ranks.get(candidate)
                        if rank:
                            bits = math.log2(rank + 1) + _case_bits(token) + leet_bits + reverse_bits
                            matches.append(Match(kind, start, end, bits))
    return matches


def _keyboard_matches(password: str) -> list[Match]:
    lowered = password.lower()
    if len(lowered) != len(password):  # rare Unicode case mappings change length
        return []
    runs = KEYBOARD_RUNS + tuple(r[::-1] for r in KEYBOARD_RUNS)
    matches = []
    for start in range(len(password)):
        for end in range(start + 3, min(len(password), start + 28) + 1):
            token = lowered[start:end]
            if any(token in run for run in runs):
                bits = math.log2(90) + math.log2(end - start) + _case_bits(password[start:end])
                matches.append(Match("keyboard", start, end, bits))
    return matches


def _sequence_matches(password: str) -> list[Match]:
    matches = []
    for start in range(len(password) - 2):
        step = ord(password[start + 1]) - ord(password[start])
        if step not in (1, -1):
            continue
        end = start + 2
        while end < len(password) and ord(password[end]) - ord(password[end - 1]) == step:
            end += 1
            token = password[start:end]
            if token.isalnum():
                base = 10 if token.isdigit() else 26
                bits = math.log2(base) + math.log2(len(token)) + (step < 0) + _case_bits(token)
                matches.append(Match("sequence", start, end, bits))
    return matches


def _repeat_matches(password: str, personal: dict[str, int]) -> list[Match]:
    matches = []
    for start in range(len(password)):
        for m in filter(None, (re.compile(p, re.S).match(password, start)
                               for p in (r"(.)\1{2,}", r"(.{2,}?)\1+"))):
            unit = m.group(1)
            unit_bits, _ = _cheapest_split(unit, personal)
            count = len(m.group(0)) // len(unit)
            matches.append(Match("repeat", start, m.end(), unit_bits + math.log2(count)))
    return matches


def _date_matches(password: str) -> list[Match]:
    matches = []
    last_year = date.today().year + 10
    for m in re.finditer(r"(?=((?:19|20)[0-9]{2}))", password):
        if int(m.group(1)) <= last_year:
            matches.append(Match("date", m.start(), m.start() + 4, math.log2(last_year - 1900)))
    day_first = r"(?=((\d{1,2})([-/. ]?)(\d{1,2})\3((?:19|20)\d\d|\d\d)))"
    year_first = r"(?=(((?:19|20)\d\d)([-/. ]?)(\d{1,2})\3(\d{1,2})))"
    for pattern in (day_first, year_first):
        for m in re.finditer(pattern, password, re.A):
            numbers = [int(m.group(2)), int(m.group(4)), int(m.group(5))]
            a, b = numbers[:2] if pattern is day_first else numbers[1:]
            if 1 <= min(a, b) <= 12 and max(a, b) <= 31 and len(m.group(1)) >= 6:
                bits = math.log2(366 * 130) + (2 if m.group(3) else 0)
                matches.append(Match("date", m.start(), m.start() + len(m.group(1)), bits))
    return matches


def _separator_matches(password: str) -> list[Match]:
    """The same separator between several words adds almost nothing after the first."""
    matches = []
    for sep in " -_.":
        if len(re.findall(r"[^\W\d_]{2,}", password)) >= 3 and password.count(sep) >= 2:
            matches += [Match("separator", i, i + 1, 1.0) for i, c in enumerate(password) if c == sep]
    return matches


def _cheapest_split(password: str, personal: dict[str, int]) -> tuple[float, list[Match]]:
    """Find the lowest-cost way to build the password (dynamic programming)."""
    n = len(password)
    char_bits = math.log2(_pool_size(password) or 1)
    by_end: dict[int, list[Match]] = {}
    found = (_dictionary_matches(password, personal) + _keyboard_matches(password)
             + _sequence_matches(password) + _date_matches(password)
             + _separator_matches(password) + _repeat_matches(password, personal))
    for match in found:
        by_end.setdefault(match.end, []).append(match)

    best = [0.0] * (n + 1)
    chosen: list[Match | None] = [None] * (n + 1)
    for end in range(1, n + 1):
        best[end] = best[end - 1] + char_bits
        for match in by_end.get(end, ()):
            # One extra bit per piece: the attacker must also guess the structure.
            cost = best[match.start] + match.bits + 1
            if cost < best[end]:
                best[end], chosen[end] = cost, match

    path, end = [], n
    while end > 0:
        match = chosen[end]
        if match:
            path.append(match)
        end = match.start if match else end - 1
    return best[n], path[::-1]


def analyze(password: str, personal_info: list[str] | None = None) -> Report:
    """Estimate how hard a password is to guess."""
    if not password:
        return Report("Very weak", 0.0, 0, suggestions=["Enter a password."])

    words = [w for item in personal_info or [] for w in [item, *re.split(r"[\W_]+", item)]]
    personal = {w.lower(): 1 for w in words if len(w) >= 3}
    bits, path = _cheapest_split(password[:MAX_ANALYZED], personal)
    matches = [m for m in path if m.kind != "separator"]
    strength = next(label for minimum, label in LEVELS if bits >= minimum)

    suggestions = []
    if len(password) < MIN_LENGTH:
        strength = "Very weak"
        suggestions.append(f"Use at least {MIN_LENGTH} characters; 14 or more is better.")
    if bits < LEVELS[1][0]:
        suggestions += [ADVICE[kind] for kind in dict.fromkeys(m.kind for m in matches)]
        if len(password) >= MIN_LENGTH:
            suggestions.append("Make it longer. Length helps more than extra symbols.")
        suggestions.append("Or generate one: python main.py --generate")
    return Report(strength, bits, len(password), matches, suggestions)


def format_duration(seconds: float) -> str:
    if seconds < 1:
        return "less than a second"
    units = [("year", 31_557_600), ("day", 86_400), ("hour", 3600), ("minute", 60), ("second", 1)]
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            if name == "year" and value >= 1e9:
                return "over a billion years"
            for scale, word in ((1e6, " million"), (1e3, " thousand")):
                if value >= scale:
                    return f"{value / scale:,.0f}{word} {name}s"
            return f"{value:.0f} {name}{'' if round(value) == 1 else 's'}"
    return "less than a second"
