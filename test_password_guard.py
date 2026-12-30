"""Unit tests for Password Guard — run with: python3 -m unittest -v"""
import unittest

from password_guard import (
    AMBIGUOUS_CHARACTERS,
    MAX_COUNT,
    MAX_LENGTH,
    WORDLIST,
    compare_similarity,
    edit_distance,
    entropy_bits,
    evaluate_password,
    find_disguised_word,
    find_keyboard_walk,
    find_name_year,
    find_repeated_block,
    generate_password,
    generate_phrase,
    has_date_suffix,
    normalize_disguise,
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
        # The disguised-word warning is more specific than the generic
        # year/date one, so it replaces it for word+year passwords.
        self.assertTrue(any("Disguised common word" in p for p in r["problems"]))


class TestDisguisedWords(unittest.TestCase):
    def test_leet_disguise_detected_and_penalized(self):
        self.assertEqual(normalize_disguise("P@ssw0rd"), "password")
        self.assertEqual(find_disguised_word("P@ssw0rd"), "password")
        self.assertEqual(find_disguised_word("M0nkey!"), "monkey")
        r = evaluate_password("P@ssw0rd")
        self.assertEqual(r["level"], "WEAK")
        self.assertLessEqual(r["bits"], 28)
        self.assertTrue(any("Disguised common word" in p and "password" in p
                            for p in r["problems"]))

    def test_word_plus_year_is_disguised(self):
        self.assertEqual(find_disguised_word("Ahmed2024"), "ahmed")
        self.assertEqual(find_disguised_word("Falcon2024!"), "falcon")
        r = evaluate_password("Ahmed2024")
        self.assertEqual(r["level"], "WEAK")

    def test_name_plus_year_pattern(self):
        self.assertEqual(find_name_year("Karim1998!"), ("Karim", "1998"))
        r = evaluate_password("Karim1998!")
        self.assertLessEqual(r["bits"], 35)
        self.assertTrue(any("Name/word + year" in p for p in r["problems"]))

    def test_strong_passwords_not_flagged(self):
        # A word among other material is not a disguise.
        self.assertIsNone(find_disguised_word("Tr7!falcon-River-92"))
        self.assertIsNone(find_name_year("Tr7!falcon-River-92"))
        self.assertIsNone(find_disguised_word("river-falcon92"))
        # The plain common password is reported as itself, not as a disguise.
        self.assertIsNone(find_disguised_word("password"))


class TestSimilarity(unittest.TestCase):
    def test_identical_passwords(self):
        r = compare_similarity("Falcon2024!", "Falcon2024!")
        self.assertEqual(r["verdict"], "IDENTICAL")
        self.assertEqual(r["similarity"], 1.0)
        self.assertEqual(r["edit_distance"], 0)

    def test_year_change_is_too_similar(self):
        r = compare_similarity("Ahmed2024", "Ahmed2025")
        self.assertEqual(r["verdict"], "TOO SIMILAR")
        self.assertTrue(any("trailing number/year" in x for x in r["reasons"]))

    def test_capitalisation_and_leet_tweaks_are_too_similar(self):
        self.assertEqual(compare_similarity("falcon92", "Falcon92")["verdict"],
                         "TOO SIMILAR")
        r = compare_similarity("Ahmed2024", "4hm3d2025")
        self.assertEqual(r["verdict"], "TOO SIMILAR")
        self.assertTrue(any("Same core word" in x for x in r["reasons"]))

    def test_one_character_change_flagged(self):
        r = compare_similarity("Tr7!falcon-River-92", "Tr7!falcon-River-93")
        self.assertEqual(r["edit_distance"], 1)
        self.assertEqual(r["verdict"], "TOO SIMILAR")
        self.assertTrue(any("one character" in x for x in r["reasons"]))

    def test_unrelated_passwords_are_different(self):
        r = compare_similarity("Tr7!falcon-River-92", "quiet-bridge-lantern-47")
        self.assertEqual(r["verdict"], "DIFFERENT")
        self.assertLess(r["similarity"], 0.6)

    def test_empty_password_is_unknown(self):
        self.assertEqual(compare_similarity("", "Falcon2024")["verdict"], "UNKNOWN")
        self.assertEqual(compare_similarity("Falcon2024", "")["verdict"], "UNKNOWN")

    def test_edit_distance_basics(self):
        self.assertEqual(edit_distance("kitten", "sitting"), 3)
        self.assertEqual(edit_distance("", "abc"), 3)
        self.assertEqual(edit_distance("abc", ""), 3)
        self.assertEqual(edit_distance("same", "same"), 0)


class TestGenerate(unittest.TestCase):
    def test_no_ambiguous_characters_when_requested(self):
        for _ in range(50):
            pw = generate_password(20, avoid_ambiguous=True)
            self.assertEqual(len(pw), 20)
            self.assertFalse(any(c in AMBIGUOUS_CHARACTERS for c in pw))
            # All character classes are still guaranteed.
            self.assertTrue(any(c.islower() for c in pw))
            self.assertTrue(any(c.isupper() for c in pw))
            self.assertTrue(any(c.isdigit() for c in pw))
            self.assertTrue(any(not c.isalnum() for c in pw))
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

    def test_phrase_word_count_and_separator(self):
        phrase = generate_phrase(6, "_")
        words = phrase.rstrip("0123456789").split("_")
        self.assertEqual(len(words), 6)
        self.assertEqual(len(words), len(set(words)))
        self.assertTrue(all(w in WORDLIST for w in words))
        phrase = generate_phrase(3, ".")
        self.assertEqual(len(phrase.rstrip("0123456789").split(".")), 3)

    def test_phrase_default_unchanged(self):
        phrase = generate_phrase()
        words = phrase.rstrip("0123456789").rstrip("-").split("-")
        self.assertEqual(len(words), 4)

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
