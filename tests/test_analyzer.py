
"""
BLACKHEX v1.0.0
Password Analyzer Unit Tests

Tests character analysis, dictionary detection,
pattern recognition, security scoring,
classification, and recommendations.
"""

import unittest
from unittest.mock import patch

from analyzer import (
    load_wordlist,
    analyze_characters,
    is_common_password,
    has_sequential_characters,
    has_repeated_characters,
    has_predictable_patterns,
    calculate_score,
    classify_password,
    generate_recommendations,
    analyze_password,
)


# ========================================
# WORDLIST TESTS
# ========================================

class TestWordlist(unittest.TestCase):

    def test_wordlist_loading(self):
        passwords = load_wordlist()

        self.assertIsInstance(passwords, set)
        self.assertGreater(len(passwords), 0)

    def test_common_entries(self):
        passwords = load_wordlist()

        self.assertIn("password", passwords)
        self.assertIn("123456", passwords)
        self.assertIn("qwerty", passwords)


# ========================================
# CHARACTER ANALYSIS TESTS
# ========================================

class TestCharacterAnalysis(unittest.TestCase):

    def test_empty_password(self):
        result = analyze_characters("")

        self.assertEqual(result["length"], 0)
        self.assertFalse(result["uppercase"])
        self.assertFalse(result["lowercase"])
        self.assertFalse(result["digits"])
        self.assertFalse(result["special"])

    def test_lowercase_only(self):
        result = analyze_characters("abcdef")

        self.assertTrue(result["lowercase"])
        self.assertFalse(result["uppercase"])
        self.assertFalse(result["digits"])
        self.assertFalse(result["special"])

    def test_uppercase_only(self):
        result = analyze_characters("ABCDEF")

        self.assertTrue(result["uppercase"])
        self.assertFalse(result["lowercase"])

    def test_digits_only(self):
        result = analyze_characters("123456")

        self.assertTrue(result["digits"])
        self.assertFalse(result["uppercase"])
        self.assertFalse(result["lowercase"])

    def test_special_characters(self):
        result = analyze_characters("@#$!")

        self.assertTrue(result["special"])

    def test_mixed_characters(self):
        result = analyze_characters("Hello123@")

        self.assertEqual(result["length"], 9)
        self.assertTrue(result["uppercase"])
        self.assertTrue(result["lowercase"])
        self.assertTrue(result["digits"])
        self.assertTrue(result["special"])


# ========================================
# DICTIONARY DETECTION TESTS
# ========================================

class TestDictionaryDetection(unittest.TestCase):

    @patch(
        "analyzer.COMMON_PASSWORDS",
        {"password", "123456", "qwerty"}
    )
    def test_common_password(self):
        self.assertTrue(
            is_common_password("password")
        )

    @patch(
        "analyzer.COMMON_PASSWORDS",
        {"password"}
    )
    def test_case_insensitive_detection(self):
        self.assertTrue(
            is_common_password("PASSWORD")
        )

        self.assertTrue(
            is_common_password("Password")
        )

    @patch(
        "analyzer.COMMON_PASSWORDS",
        {"password", "123456"}
    )
    def test_unlisted_password(self):
        self.assertFalse(
            is_common_password("X9$mP2@kL7#zQ5!n")
        )

    def test_empty_password(self):
        self.assertFalse(
            is_common_password("")
        )


# ========================================
# SEQUENTIAL CHARACTER TESTS
# ========================================

class TestSequentialCharacters(unittest.TestCase):

    def test_ascending_letters(self):
        self.assertTrue(
            has_sequential_characters("abcd")
        )

    def test_descending_letters(self):
        self.assertTrue(
            has_sequential_characters("dcba")
        )

    def test_ascending_numbers(self):
        self.assertTrue(
            has_sequential_characters("1234")
        )

    def test_descending_numbers(self):
        self.assertTrue(
            has_sequential_characters("4321")
        )

    def test_uppercase_sequence(self):
        self.assertTrue(
            has_sequential_characters("ABCD")
        )

    def test_embedded_sequence(self):
        self.assertTrue(
            has_sequential_characters("Xabcd@9")
        )

    def test_no_sequence(self):
        self.assertFalse(
            has_sequential_characters("X9$mP2@k")
        )

    def test_short_sequence(self):
        self.assertFalse(
            has_sequential_characters("abc")
        )


# ========================================
# REPEATED CHARACTER TESTS
# ========================================

class TestRepeatedCharacters(unittest.TestCase):

    def test_repeated_letters(self):
        self.assertTrue(
            has_repeated_characters("aaa")
        )

    def test_repeated_numbers(self):
        self.assertTrue(
            has_repeated_characters("111")
        )

    def test_repeated_special_characters(self):
        self.assertTrue(
            has_repeated_characters("@@@")
        )

    def test_embedded_repetition(self):
        self.assertTrue(
            has_repeated_characters("Xaaa9@")
        )

    def test_two_repeated_characters(self):
        self.assertFalse(
            has_repeated_characters("aa")
        )

    def test_no_repetition(self):
        self.assertFalse(
            has_repeated_characters("X9$mP2@k")
        )


# ========================================
# PREDICTABLE PATTERN TESTS
# ========================================

class TestPredictablePatterns(unittest.TestCase):

    def test_common_word(self):
        self.assertTrue(
            has_predictable_patterns("Password123!")
        )

    def test_keyboard_pattern(self):
        self.assertTrue(
            has_predictable_patterns("qwerty89@")
        )

    def test_year_pattern(self):
        self.assertTrue(
            has_predictable_patterns("Hello2026")
        )

    def test_repeated_group(self):
        self.assertTrue(
            has_predictable_patterns("abcabc")
        )

    def test_leetspeak_pattern(self):
        self.assertTrue(
            has_predictable_patterns("p@ssword123")
        )

    def test_no_predictable_pattern(self):
        self.assertFalse(
            has_predictable_patterns("X9$mP2@kL7#zQ5!n")
        )


# ========================================
# SECURITY SCORING TESTS
# ========================================

class TestSecurityScoring(unittest.TestCase):

    def setUp(self):
        self.characters = analyze_characters(
            "X9$mP2@kL7#zQ5!nR8&w"
        )

    def test_maximum_score(self):
        score = calculate_score(
            self.characters,
            100.0,
            False,
            False,
            False,
            False,
        )

        self.assertEqual(score, 100)

    def test_empty_password_score(self):
        score = calculate_score(
            analyze_characters(""),
            0.0,
            False,
            False,
            False,
            False,
        )

        self.assertEqual(score, 0)

    def test_common_password_cap(self):
        score = calculate_score(
            self.characters,
            100.0,
            True,
            False,
            False,
            False,
        )

        self.assertLessEqual(score, 20)

    def test_sequential_penalty(self):
        score = calculate_score(
            self.characters,
            100.0,
            False,
            True,
            False,
            False,
        )

        self.assertEqual(score, 85)

    def test_repetition_penalty(self):
        score = calculate_score(
            self.characters,
            100.0,
            False,
            False,
            True,
            False,
        )

        self.assertEqual(score, 85)

    def test_predictable_pattern_penalty(self):
        score = calculate_score(
            self.characters,
            100.0,
            False,
            False,
            False,
            True,
        )

        self.assertEqual(score, 80)

    def test_combined_penalties(self):
        score = calculate_score(
            self.characters,
            100.0,
            False,
            True,
            True,
            True,
        )

        self.assertEqual(score, 50)

    def test_short_password_cap(self):
        score = calculate_score(
            analyze_characters("Ab1@"),
            100.0,
            False,
            False,
            False,
            False,
        )

        self.assertLessEqual(score, 40)

    def test_score_cannot_be_negative(self):
        score = calculate_score(
            analyze_characters("aaa"),
            0.0,
            True,
            True,
            True,
            True,
        )

        self.assertEqual(score, 0)


# ========================================
# CLASSIFICATION TESTS
# ========================================

class TestPasswordClassification(unittest.TestCase):

    def test_classification_boundaries(self):
        cases = [
            (0, "Very Weak"),
            (20, "Very Weak"),
            (21, "Weak"),
            (40, "Weak"),
            (41, "Fair"),
            (60, "Fair"),
            (61, "Moderate"),
            (80, "Moderate"),
            (81, "Strong"),
            (100, "Strong"),
        ]

        for score, expected in cases:
            with self.subTest(score=score):
                self.assertEqual(
                    classify_password(score),
                    expected,
                )


# ========================================
# RECOMMENDATION TESTS
# ========================================

class TestRecommendations(unittest.TestCase):

    def test_short_password_recommendation(self):
        recommendations = generate_recommendations(
            analyze_characters("abc"),
            False,
            False,
            False,
            False,
            14.0,
        )

        self.assertTrue(
            any(
                "length" in message.lower()
                for message in recommendations
            )
        )

    def test_common_password_recommendation(self):
        recommendations = generate_recommendations(
            analyze_characters("password"),
            True,
            False,
            False,
            True,
            37.6,
        )

        self.assertTrue(
            any(
                "commonly used" in message.lower()
                for message in recommendations
            )
        )

    def test_sequence_recommendation(self):
        recommendations = generate_recommendations(
            analyze_characters("abcd1234"),
            False,
            True,
            False,
            False,
            40.0,
        )

        self.assertTrue(
            any(
                "sequential" in message.lower()
                for message in recommendations
            )
        )

    def test_strong_password_recommendation(self):
        recommendations = generate_recommendations(
            analyze_characters(
                "X9$mP2@kL7#zQ5!nR8&w"
            ),
            False,
            False,
            False,
            False,
            100.0,
        )

        self.assertTrue(
            any(
                "no obvious weaknesses" in message.lower()
                for message in recommendations
            )
        )


# ========================================
# COMPLETE ANALYSIS TESTS
# ========================================

class TestPasswordAnalysis(unittest.TestCase):

    def test_empty_password(self):
        result = analyze_password("")

        self.assertEqual(result["score"], 0)
        self.assertEqual(
            result["classification"], "Very Weak"
        )

    @patch(
        "analyzer.COMMON_PASSWORDS",
        {"password"}
    )
    def test_weak_password(self):
        result = analyze_password("password")

        self.assertTrue(result["common_password"])
        self.assertLessEqual(result["score"], 20)

        self.assertEqual(
            result["classification"], "Very Weak"
        )

    def test_strong_password(self):
        result = analyze_password(
            "X9$mP2@kL7#zQ5!nR8&w"
        )

        self.assertGreaterEqual(result["score"], 81)

        self.assertEqual(
            result["classification"], "Strong"
        )

    def test_result_structure(self):
        result = analyze_password("Hello123@")

        expected_keys = {
            "length",
            "uppercase",
            "lowercase",
            "digits",
            "special",
            "entropy",
            "common_password",
            "sequential_characters",
            "repeated_characters",
            "predictable_patterns",
            "score",
            "classification",
            "recommendations",
        }

        self.assertEqual(
            set(result.keys()),
            expected_keys,
        )

    def test_password_not_returned(self):
        password = "X9$mP2@kL7#zQ5!n"

        result = analyze_password(password)

        self.assertNotIn("password", result)
        self.assertNotIn(password, str(result))

    def test_score_range(self):
        passwords = [
            "",
            "password",
            "123456",
            "aaaaaaaa",
            "Password123!",
            "Hello123@",
            "X9$mP2@kL7#zQ5!nR8&w",
        ]

        for password in passwords:
            with self.subTest(password=password):
                result = analyze_password(password)

                self.assertGreaterEqual(
                    result["score"], 0
                )

                self.assertLessEqual(
                    result["score"], 100
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
