"""Entropy calculations used to identify likely random secrets."""


from collections import Counter
from math import log2


def shannon_entropy(value: str) -> float:
    """Return Shannon entropy in bits per character for *value*."""
    if not value:
        return 0.0

    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * log2(count / length) for count in counts.values())
