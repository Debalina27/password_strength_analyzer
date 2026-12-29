"""Look a password up in Have I Been Pwned without revealing it.

Only the first 5 characters of the SHA-1 hash are sent (k-anonymity). The
service returns every matching suffix and the comparison happens locally.
"""

import hashlib
import urllib.request

API_URL = "https://api.pwnedpasswords.com/range/"


def breach_count(password: str, timeout: float = 10) -> int:
    """Return how often the password appears in known breaches (0 = not found).

    Raises OSError if the service cannot be reached.
    """
    # SHA-1 is what the API requires; it is not used here to protect anything.
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    request = urllib.request.Request(
        API_URL + prefix,
        headers={"User-Agent": "Password-Strength-Analyzer", "Add-Padding": "true"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        body = response.read().decode("utf-8")
    for line in body.splitlines():
        candidate, _, count = line.partition(":")
        if candidate.strip() == suffix:
            return int(count)
    return 0
