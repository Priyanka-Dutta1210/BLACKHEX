
"""
BLACKHEX v1.0.0
Entropy Module Unit Tests

Tests character pool calculation, theoretical entropy
estimation, and entropy classification.
"""

import unittest
import math

from entropy import (
    get_character_pool_size,
    calculate_entropy,
    classify_entropy,
)


class TestCharacterPool(unittest.TestCase):
    """Test character pool size calculation."""

    def test_empty_password(self):
        self.assertEqual(
            get_character_pool_size(""), 0
        )

    def test_lowercase_only(self):
        self.assertEqual(
            get_character_pool_size("abcdef"), 26
        )

    def test_uppercase_only(self):
        self.assertEqual(
            get_character_pool_size("ABCDEF"), 26
        )

    def test_digits_only(self):
        self.assertEqual(
            get_character_pool_size("123456"), 10
        )

    def test_special_characters_only(self):
        self.assertEqual(
            get_character_pool_size("@#$%!"), 32
        )

    def test_mixed_case(self):
        self.assertEqual(
            get_character_pool_size("HelloWorld"), 52
        )

    def test_letters_and_digits(self):
        self.assertEqual(
            get_character_pool_size("Hello123"), 62
        )

    def test_all_character_categories(self):
        self.assertEqual(
            get_character_pool_size("Hello123@"), 94
        )

    def test_space_only(self):
        self.assertEqual(
            get_character_pool_size(" "), 1
        )

    def test_password_with_space(self):
        self.assertEqual(
            get_character_pool_size("Hello World"), 53
        )


class TestEntropyCalculation(unittest.TestCase):
    """Test theoretical entropy calculation."""

    def test_empty_password(self):
        self.assertEqual(
            calculate_entropy(""), 0.0
        )

    def test_numeric_password(self):
        expected = 4 * math.log2(10)

        self.assertAlmostEqual(
            calculate_entropy("1234"),
            round(expected, 2),
            places=2,
        )

    def test_lowercase_password(self):
        expected = 8 * math.log2(26)

        self.assertAlmostEqual(
            calculate_entropy("password"),
            round(expected, 2),
            places=2,
        )

    def test_mixed_password(self):
        expected = 9 * math.log2(94)

        self.assertAlmostEqual(
            calculate_entropy("Hello123@"),
            round(expected, 2),
            places=2,
        )

    def test_longer_password_has_more_entropy(self):
        short_password = "abcdef"
        long_password = "abcdefghijkl"

        self.assertGreater(
            calculate_entropy(long_password),
            calculate_entropy(short_password),
        )

    def test_larger_pool_has_more_entropy(self):
        self.assertGreater(
            calculate_entropy("Abc123@"),
            calculate_entropy("abcdefg"),
        )

    def test_space_only_password(self):
        self.assertEqual(
            calculate_entropy("    "), 0.0
        )

    def test_entropy_is_non_negative(self):
        passwords = [
            "",
            "a",
            "123",
            "Hello123@",
            "X9$mP2@kL7#zQ5!n",
        ]

        for password in passwords:
            with self.subTest(password=password):
                self.assertGreaterEqual(
                    calculate_entropy(password), 0
                )


class TestEntropyClassification(unittest.TestCase):
    """Test entropy classification thresholds."""

    def test_very_weak(self):
        self.assertEqual(
            classify_entropy(10), "Very Weak"
        )

    def test_weak(self):
        self.assertEqual(
            classify_entropy(30), "Weak"
        )

    def test_fair(self):
        self.assertEqual(
            classify_entropy(45), "Fair"
        )

    def test_moderate(self):
        self.assertEqual(
            classify_entropy(70), "Moderate"
        )

    def test_strong(self):
        self.assertEqual(
            classify_entropy(100), "Strong"
        )

    def test_boundary_values(self):
        cases = [
            (0, "Very Weak"),
            (27.99, "Very Weak"),
            (28, "Weak"),
            (35.99, "Weak"),
            (36, "Fair"),
            (59.99, "Fair"),
            (60, "Moderate"),
            (79.99, "Moderate"),
            (80, "Strong"),
        ]

        for entropy, expected in cases:
            with self.subTest(entropy=entropy):
                self.assertEqual(
                    classify_entropy(entropy),
                    expected,
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
