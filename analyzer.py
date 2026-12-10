
"""
BLACKHEX v1.0.0
Password Security Analysis Engine

Analyzes password strength, detects common weaknesses,
calculates security scores, and provides recommendations.
"""

import re
import string
from pathlib import Path

from entropy import calculate_entropy


# Wordlist location
WORDLIST_PATH = (
    Path(__file__).resolve().parent
    / "wordlists"
    / "common_passwords.txt"
)


def load_wordlist() -> set[str]:
    """Load common passwords into a set."""

    passwords = WORDLIST_PATH.read_text(
        encoding="utf-8-sig"
    ).splitlines()

    return {
        password.casefold()
        for password in passwords
        if password
    }


# Load the wordlist once when the module is imported.
COMMON_PASSWORDS = load_wordlist()


def analyze_characters(password: str) -> dict:
    """Analyze password character composition."""

    return {
        "length": len(password),
        "uppercase": any(
            char.isupper() for char in password
        ),
        "lowercase": any(
            char.islower() for char in password
        ),
        "digits": any(
            char.isdigit() for char in password
        ),
        "special": any(
            char in string.punctuation
            for char in password
        ),
    }


def is_common_password(password: str) -> bool:
    """Check whether a password exists in the wordlist."""

    return password.casefold() in COMMON_PASSWORDS


def has_sequential_characters(password: str) -> bool:
    """Detect ascending and descending character sequences."""

    password = password.lower()

    sequences = [
        string.ascii_lowercase,
        string.digits,
    ]

    for sequence in sequences:

        for index in range(len(sequence) - 3):

            pattern = sequence[index:index + 4]

            if pattern in password:
                return True

            if pattern[::-1] in password:
                return True

    return False


def has_repeated_characters(password: str) -> bool:
    """Detect three or more consecutive identical characters."""

    return bool(re.search(r"(.)\1{2,}", password, re.DOTALL))


def has_predictable_patterns(password: str) -> bool:
    """Detect common words and predictable password patterns."""

    password = password.casefold()

    common_patterns = [
        "password",
        "qwerty",
        "admin",
        "letmein",
        "welcome",
        "iloveyou",
        "asdf",
        "zxcv",
        "qazwsx",
        "passw0rd",
        "p@ssword",
    ]

    for pattern in common_patterns:

        if pattern in password:
            return True

    # Detect years commonly included in passwords.
    if re.search(r"(19[0-9]{2}|20[0-9]{2})", password):
        return True

    # Detect repeated groups such as abcabc or xyxyxy.
    if re.search(r"(.{2,4})\1+", password):
        return True

    return False


def calculate_score(
    characters: dict,
    entropy: float,
    common: bool,
    sequential: bool,
    repeated: bool,
    predictable: bool,
) -> int:
    """Calculate a heuristic security score from 0 to 100."""

    length = characters["length"]

    if length == 0:
        return 0

    score = 0

    # ----------------------------------------
    # Length score: Maximum 50 points
    # ----------------------------------------

    if length >= 20:
        score += 50

    elif length >= 16:
        score += 40

    elif length >= 12:
        score += 30

    elif length >= 8:
        score += 20

    else:
        score += 10

    # ----------------------------------------
    # Character diversity: Maximum 20 points
    # ----------------------------------------

    if characters["uppercase"]:
        score += 5

    if characters["lowercase"]:
        score += 5

    if characters["digits"]:
        score += 5

    if characters["special"]:
        score += 5

    # ----------------------------------------
    # Entropy score: Maximum 30 points
    # ----------------------------------------

    if entropy >= 80:
        score += 30

    elif entropy >= 60:
        score += 25

    elif entropy >= 40:
        score += 20

    elif entropy >= 28:
        score += 10

    # ----------------------------------------
    # Security penalties
    # ----------------------------------------

    if sequential:
        score -= 15

    if repeated:
        score -= 15

    if predictable:
        score -= 20

    # Common passwords cannot receive a high score.
    if common:
        score = min(score, 20)

    # Short passwords are classified as weak.
    if length < 8:
        score = min(score, 40)

    # Passwords shorter than 15 characters
    # cannot receive a Strong classification.
    if length < 15:
        score = min(score, 80)

    # Keep score within the valid range.
    return max(0, min(score, 100))


def classify_password(score: int) -> str:
    """Convert a security score into a classification."""

    if score <= 20:
        return "Very Weak"

    elif score <= 40:
        return "Weak"

    elif score <= 60:
        return "Fair"

    elif score <= 80:
        return "Moderate"

    else:
        return "Strong"


def generate_recommendations(
    characters: dict,
    common: bool,
    sequential: bool,
    repeated: bool,
    predictable: bool,
    entropy: float,
) -> list[str]:
    """Generate recommendations based on detected weaknesses."""

    recommendations = []

    if characters["length"] < 15:
        recommendations.append(
            "Increase password length to at least 15 characters."
        )

    if common:
        recommendations.append(
            "Avoid commonly used passwords. Choose a unique password."
        )

    if sequential:
        recommendations.append(
            "Avoid sequential characters such as abcd or 1234."
        )

    if repeated:
        recommendations.append(
            "Avoid repeating the same character multiple times."
        )

    if predictable:
        recommendations.append(
            "Avoid predictable words, dates, and keyboard patterns."
        )

    if entropy < 60:
        recommendations.append(
            "Use a longer randomly generated password or passphrase."
        )

    if not any([
        characters["uppercase"],
        characters["digits"],
        characters["special"],
    ]):
        recommendations.append(
            "Consider using a larger character pool or a longer passphrase."
        )

    if not recommendations:
        recommendations.append(
            "No obvious weaknesses detected. Keep this password unique."
        )

    return recommendations


def analyze_password(password: str) -> dict:
    """Perform a complete password security analysis."""

    characters = analyze_characters(password)

    entropy = calculate_entropy(password)

    common = is_common_password(password)

    sequential = has_sequential_characters(password)

    repeated = has_repeated_characters(password)

    predictable = has_predictable_patterns(password)

    score = calculate_score(
        characters,
        entropy,
        common,
        sequential,
        repeated,
        predictable,
    )

    classification = classify_password(score)

    recommendations = generate_recommendations(
        characters,
        common,
        sequential,
        repeated,
        predictable,
        entropy,
    )

    return {
        "length": characters["length"],
        "uppercase": characters["uppercase"],
        "lowercase": characters["lowercase"],
        "digits": characters["digits"],
        "special": characters["special"],
        "entropy": entropy,
        "common_password": common,
        "sequential_characters": sequential,
        "repeated_characters": repeated,
        "predictable_patterns": predictable,
        "score": score,
        "classification": classification,
        "recommendations": recommendations,
    }
