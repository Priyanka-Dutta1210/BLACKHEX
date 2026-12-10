
"""
BLACKHEX v1.0.0
Secure Password Generation Module

Generates cryptographically secure passwords using
Python's secrets module.
"""

import secrets
import string


# Password generation configuration
MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128
DEFAULT_PASSWORD_LENGTH = 20


def validate_length(length: int) -> None:
    """Validate the requested password length."""

    if type(length) is not int:
        raise TypeError(
            "Password length must be an integer."
        )

    if length < MIN_PASSWORD_LENGTH:
        raise ValueError(
            f"Password length must be at least "
            f"{MIN_PASSWORD_LENGTH} characters."
        )

    if length > MAX_PASSWORD_LENGTH:
        raise ValueError(
            f"Password length cannot exceed "
            f"{MAX_PASSWORD_LENGTH} characters."
        )


def build_character_pool(
    uppercase: bool = True,
    lowercase: bool = True,
    digits: bool = True,
    special: bool = True,
) -> list[str]:
    """Build a list of enabled character categories."""

    categories = []

    if uppercase:
        categories.append(string.ascii_uppercase)

    if lowercase:
        categories.append(string.ascii_lowercase)

    if digits:
        categories.append(string.digits)

    if special:
        categories.append(string.punctuation)

    if not categories:
        raise ValueError(
            "At least one character category must be enabled."
        )

    return categories


def secure_shuffle(characters: list[str]) -> None:
    """Shuffle characters using a secure Fisher-Yates algorithm."""

    for index in range(len(characters) - 1, 0, -1):

        random_index = secrets.randbelow(index + 1)

        characters[index], characters[random_index] = (
            characters[random_index],
            characters[index],
        )


def generate_password(
    length: int = DEFAULT_PASSWORD_LENGTH,
    uppercase: bool = True,
    lowercase: bool = True,
    digits: bool = True,
    special: bool = True,
) -> str:
    """Generate a cryptographically secure random password."""

    # Validate the requested length.
    validate_length(length)

    # Build the enabled character categories.
    categories = build_character_pool(
        uppercase,
        lowercase,
        digits,
        special,
    )

    # Combine all enabled character categories.
    character_pool = "".join(categories)

    # Guarantee at least one character from each category.
    password = [
        secrets.choice(category)
        for category in categories
    ]

    # Fill the remaining password length.
    remaining_length = length - len(password)

    for _ in range(remaining_length):

        password.append(
            secrets.choice(character_pool)
        )

    # Securely randomize character positions.
    secure_shuffle(password)

    # Convert the character list into a string.
    return "".join(password)
