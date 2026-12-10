
"""
BLACKHEX v1.0.0
Password Generator Unit Tests

Tests password length validation, character pool
configuration, secure shuffling, and password generation.
"""

import unittest
import string

from unittest.mock import patch

from generator import (
    MIN_PASSWORD_LENGTH,
    MAX_PASSWORD_LENGTH,
    DEFAULT_PASSWORD_LENGTH,
    validate_length,
    build_character_pool,
    secure_shuffle,
    generate_password,
)


# ========================================
# LENGTH VALIDATION TESTS
# ========================================

class TestLengthValidation(unittest.TestCase):

    def test_valid_length(self):
        self.assertIsNone(validate_length(20))

    def test_minimum_length(self):
        self.assertIsNone(
            validate_length(MIN_PASSWORD_LENGTH)
        )

    def test_maximum_length(self):
        self.assertIsNone(
            validate_length(MAX_PASSWORD_LENGTH)
        )

    def test_below_minimum_length(self):
        with self.assertRaises(ValueError):
            validate_length(MIN_PASSWORD_LENGTH - 1)

    def test_above_maximum_length(self):
        with self.assertRaises(ValueError):
            validate_length(MAX_PASSWORD_LENGTH + 1)

    def test_zero_length(self):
        with self.assertRaises(ValueError):
            validate_length(0)

    def test_negative_length(self):
        with self.assertRaises(ValueError):
            validate_length(-10)

    def test_invalid_data_types(self):
        invalid_lengths = [
            "20",
            20.5,
            None,
            True,
        ]

        for length in invalid_lengths:
            with self.subTest(length=length):
                with self.assertRaises(TypeError):
                    validate_length(length)


# ========================================
# CHARACTER POOL TESTS
# ========================================

class TestCharacterPool(unittest.TestCase):

    def test_all_categories(self):
        categories = build_character_pool()

        self.assertEqual(len(categories), 4)

        self.assertEqual(
            len("".join(categories)), 94
        )

    def test_uppercase_only(self):
        categories = build_character_pool(
            uppercase=True,
            lowercase=False,
            digits=False,
            special=False,
        )

        self.assertEqual(
            categories,
            [string.ascii_uppercase],
        )

    def test_lowercase_only(self):
        categories = build_character_pool(
            uppercase=False,
            lowercase=True,
            digits=False,
            special=False,
        )

        self.assertEqual(
            categories,
            [string.ascii_lowercase],
        )

    def test_digits_only(self):
        categories = build_character_pool(
            uppercase=False,
            lowercase=False,
            digits=True,
            special=False,
        )

        self.assertEqual(
            categories,
            [string.digits],
        )

    def test_special_only(self):
        categories = build_character_pool(
            uppercase=False,
            lowercase=False,
            digits=False,
            special=True,
        )

        self.assertEqual(
            categories,
            [string.punctuation],
        )

    def test_no_categories(self):
        with self.assertRaises(ValueError):
            build_character_pool(
                uppercase=False,
                lowercase=False,
                digits=False,
                special=False,
            )


# ========================================
# SECURE SHUFFLE TESTS
# ========================================

class TestSecureShuffle(unittest.TestCase):

    def test_preserves_length(self):
        characters = list("BLACKHEX123!")

        original_length = len(characters)

        secure_shuffle(characters)

        self.assertEqual(
            len(characters),
            original_length,
        )

    def test_preserves_characters(self):
        characters = list("BLACKHEX123!")

        original = characters.copy()

        secure_shuffle(characters)

        self.assertCountEqual(
            characters,
            original,
        )

    def test_empty_list(self):
        characters = []

        secure_shuffle(characters)

        self.assertEqual(characters, [])

    def test_single_character(self):
        characters = ["A"]

        secure_shuffle(characters)

        self.assertEqual(characters, ["A"])

    @patch(
        "generator.secrets.randbelow",
        return_value=0,
    )
    def test_controlled_shuffle(self, mock_randbelow):
        characters = ["A", "B", "C", "D"]

        secure_shuffle(characters)

        self.assertEqual(
            characters,
            ["B", "C", "D", "A"],
        )

        self.assertEqual(
            mock_randbelow.call_count,
            3,
        )


# ========================================
# PASSWORD GENERATION TESTS
# ========================================

class TestPasswordGeneration(unittest.TestCase):

    def test_default_length(self):
        password = generate_password()

        self.assertEqual(
            len(password),
            DEFAULT_PASSWORD_LENGTH,
        )

    def test_custom_length(self):
        password = generate_password(length=32)

        self.assertEqual(len(password), 32)

    def test_minimum_length(self):
        password = generate_password(
            length=MIN_PASSWORD_LENGTH
        )

        self.assertEqual(
            len(password),
            MIN_PASSWORD_LENGTH,
        )

    def test_maximum_length(self):
        password = generate_password(
            length=MAX_PASSWORD_LENGTH
        )

        self.assertEqual(
            len(password),
            MAX_PASSWORD_LENGTH,
        )

    def test_return_type(self):
        password = generate_password()

        self.assertIsInstance(password, str)

    def test_all_character_categories(self):
        password = generate_password(length=20)

        self.assertTrue(
            any(c in string.ascii_uppercase for c in password)
        )

        self.assertTrue(
            any(c in string.ascii_lowercase for c in password)
        )

        self.assertTrue(
            any(c in string.digits for c in password)
        )

        self.assertTrue(
            any(c in string.punctuation for c in password)
        )

    def test_uppercase_only(self):
        password = generate_password(
            length=20,
            uppercase=True,
            lowercase=False,
            digits=False,
            special=False,
        )

        self.assertTrue(
            all(c in string.ascii_uppercase for c in password)
        )

    def test_lowercase_only(self):
        password = generate_password(
            length=20,
            uppercase=False,
            lowercase=True,
            digits=False,
            special=False,
        )

        self.assertTrue(
            all(c in string.ascii_lowercase for c in password)
        )

    def test_digits_only(self):
        password = generate_password(
            length=20,
            uppercase=False,
            lowercase=False,
            digits=True,
            special=False,
        )

        self.assertTrue(
            all(c in string.digits for c in password)
        )

    def test_special_only(self):
        password = generate_password(
            length=20,
            uppercase=False,
            lowercase=False,
            digits=False,
            special=True,
        )

        self.assertTrue(
            all(c in string.punctuation for c in password)
        )

    def test_disabled_special_characters(self):
        password = generate_password(
            length=20,
            special=False,
        )

        self.assertFalse(
            any(c in string.punctuation for c in password)
        )

    def test_no_enabled_categories(self):
        with self.assertRaises(ValueError):
            generate_password(
                uppercase=False,
                lowercase=False,
                digits=False,
                special=False,
            )

    def test_invalid_password_length(self):
        with self.assertRaises(ValueError):
            generate_password(length=4)

    def test_invalid_password_length_type(self):
        with self.assertRaises(TypeError):
            generate_password(length="20") # pyright: ignore[reportArgumentType]

    @patch(
        "generator.secrets.choice",
        side_effect=lambda pool: pool[0],
    )
    def test_secure_random_selection(self, mock_choice):
        password = generate_password(length=20)

        self.assertEqual(len(password), 20)

        self.assertEqual(
            mock_choice.call_count,
            20,
        )

    def test_generated_password_variation(self):
        passwords = {
            generate_password(length=32)
            for _ in range(50)
        }

        # A basic variation check, not proof of randomness.
        self.assertGreater(len(passwords), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
