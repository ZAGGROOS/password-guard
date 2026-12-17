"""Unit tests for Password Guard — run with: python3 -m unittest -v"""
import unittest

from password_guard import (
    MAX_COUNT,
    MAX_LENGTH,
    WORDLIST,
    entropy_bits,
    evaluate_password,
    find_keyboard_walk,
    find_repeated_block,
    generate_password,
    generate_phrase,
    has_date_suffix,
    parse_int,
)


class TestEvaluate(unittest.TestCase):
    def test_common_password_is_weak(self):
        r = evaluate_password("123456")
        self.assertEqual(r["level"], "WEAK")
        self.assertTrue(any("common leaked" in p for p in r["problems"]))

    def test_strong_password_is_excellent(self):
        r = evaluate_password("Tr7!falcon-River-92")
        self.assertEqual(r["level"], "EXCELLENT")
        self.assertEqual(r["problems"], [])

    def test_short_password_flagged(self):
        r = evaluate_password("Ab1!")
        self.assertTrue(any("Too short" in p for p in r["problems"]))

    def test_entropy_grows_with_length(self):
        self.assertGreater(entropy_bits("abcdefgh1234"), entropy_bits("abc"))


class TestPatterns(unittest.TestCase):
    def test_keyboard_walk_detected(self):
        self.assertEqual(find_keyboard_walk("Xqwerty9!"), "qwer")
        self.assertIsNotNone(find_keyboard_walk("pass1qaz"))
        r = evaluate_password("Qwerty123456!")
        self.assertTrue(any("keyboard walk" in p for p in r["problems"]))

    def test_repeated_block_detected(self):
        self.assertEqual(find_repeated_block("abcabc99"), "abcabc")
        self.assertIsNotNone(find_repeated_block("xy121212"))
        r = evaluate_password("AhmedAhmed1!")
        self.assertTrue(any("repeated block" in p for p in r["problems"]))

    def test_date_suffix_detected(self):
        self.assertTrue(has_date_suffix("Ahmed2024"))
        self.assertTrue(has_date_suffix("secret01/01/1990"))
        self.assertFalse(has_date_suffix("Tr7!falcon-River-92"))
        r = evaluate_password("Falcon2024!")
        self.assertFalse(any("year/date" in p for p in r["problems"]))  # '!' after the year
        r = evaluate_password("Falcon!2024")
        self.assertTrue(any("year/date" in p for p in r["problems"]))


class TestGenerate(unittest.TestCase):
    def test_generation_bounds_exist(self):
        self.assertLessEqual(MAX_LENGTH, 256)
        self.assertLessEqual(MAX_COUNT, 1000)
    def test_generated_password_shape(self):
        pw = generate_password(16)
        self.assertEqual(len(pw), 16)

    def test_phrase_words_never_repeat(self):
        for _ in range(50):
            phrase = generate_phrase()
            words = phrase.rstrip("0123456789").rstrip("-").split("-")
            self.assertEqual(len(words), len(set(words)))

    def test_wordlist_is_large_and_unique(self):
        self.assertGreaterEqual(len(WORDLIST), 500)
        self.assertEqual(len(WORDLIST), len(set(WORDLIST)))


class TestParseInt(unittest.TestCase):
    def test_valid_number(self):
        self.assertEqual(parse_int("20", "length"), 20)

    def test_invalid_number_returns_none(self):
        self.assertIsNone(parse_int("abc", "length"))


if __name__ == "__main__":
    unittest.main()
