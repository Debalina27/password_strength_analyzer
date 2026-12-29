"""Generate random passwords with the operating system's secure random source."""

import secrets
import string

SYMBOLS = "!@#$%^&*()-_=+?"
GROUPS = (string.ascii_lowercase, string.ascii_uppercase, string.digits, SYMBOLS)
MIN_LENGTH = 12


def generate_password(length: int = 16) -> str:
    """Return a random password containing every character group."""
    if length < MIN_LENGTH:
        raise ValueError(f"length must be at least {MIN_LENGTH}")
    alphabet = "".join(GROUPS)
    while True:  # redraw rather than patch, so every valid password is equally likely
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in group for c in password) for group in GROUPS):
            return password
