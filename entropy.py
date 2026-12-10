
"""
BLACKHEX v1.0.0
Password Entropy Calculation Module

Estimates theoretical password entropy based on
password length and character pool size.
"""

import math
import string


def get_character_pool_size(password: str) -> int:
    """Determine the estimated character pool size."""

    pool_size = 0

    if any(char in string.ascii_lowercase for char in password):
        pool_size += 26

    if any(char in string.ascii_uppercase for char in password):
        pool_size += 26

    if any(char in string.digits for char in password):
        pool_size += 10

    if any(char in string.punctuation for char in password):
        pool_size += len(string.punctuation)

    if " " in password:
        pool_size += 1

    return pool_size


def calculate_entropy(password: str) -> float:
    """Calculate theoretical password entropy in bits."""

    if not password:
        return 0.0

    pool_size = get_character_pool_size(password)

    if pool_size == 0:
        return 0.0

    entropy = len(password) * math.log2(pool_size)

    return round(entropy, 2)


def classify_entropy(entropy: float) -> str:
    """Classify theoretical entropy using heuristic thresholds."""

    if entropy < 28:
        return "Very Weak"

    elif entropy < 36:
        return "Weak"

    elif entropy < 60:
        return "Fair"

    elif entropy < 80:
        return "Moderate"

    else:
        return "Strong"