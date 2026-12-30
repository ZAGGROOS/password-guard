#!/usr/bin/env python3
"""
Password Guard
A 100% local tool: evaluates password strength and generates strong passwords.
It never connects to the internet and never stores the passwords you check.

Usage:
  python3 password_guard.py check          # check a password (typed hidden)
  python3 password_guard.py similar        # compare two passwords for reuse
                                           # (both typed hidden, never stored)
  python3 password_guard.py generate       # generate a strong password (16 chars)
  python3 password_guard.py generate 20 5  # generate 5 passwords, 20 chars each
  python3 password_guard.py generate --no-ambiguous
                                           # generate without look-alike
                                           # characters (0/O, 1/l/I, ...)
  python3 password_guard.py phrase         # generate an easy-to-remember passphrase
  python3 password_guard.py phrase 6 _     # passphrase: 6 words, "_" separator
"""
import getpass
import math
import random
import re
import secrets
import string
import sys

# Safety bounds for generation, so a typo can never produce a giant
# output or hang the terminal.
MAX_LENGTH = 128
MAX_COUNT = 100
MIN_PHRASE_WORDS = 3
MAX_PHRASE_WORDS = 10
MAX_SEPARATOR_LENGTH = 3

# A small sample of the world's most common leaked passwords — for warning only
COMMON_PASSWORDS = {
    "123456", "123456789", "12345678", "password", "qwerty", "111111",
    "123123", "abc123", "password1", "1234567", "12345", "1234567890",
    "admin", "letmein", "welcome", "monkey", "dragon", "football",
    "iloveyou", "master", "sunshine", "ashley", "michael", "ninja",
    "mustang", "password123", "ahmed", "mohamed", "egypt", "cairo",
}

# 590 common, easy-to-picture English words for memorable passphrases.
# A passphrase of 4 different words from this list carries ~37 bits of
# entropy from the words alone, before the trailing number is added.
WORDLIST = [
    # animals
    "cat", "dog", "bird", "fish", "lion", "tiger", "bear", "wolf", "fox", "deer",
    "rabbit", "mouse", "horse", "cow", "sheep", "goat", "pig", "duck", "hen", "owl",
    "eagle", "shark", "whale", "snake", "frog", "turtle", "monkey", "zebra", "giraffe", "camel",
    "donkey", "buffalo", "panda", "koala", "penguin", "dolphin", "octopus", "butterfly", "bee", "ant",
    "spider", "crab", "snail", "bat", "otter", "beaver", "raccoon", "falcon", "hawk", "raven",
    "crow", "sparrow", "pigeon", "goose", "swan", "peacock", "moose", "elk", "llama", "hyena",
    # nature and weather
    "river", "ocean", "sea", "lake", "mountain", "valley", "desert", "forest", "island", "beach",
    "stone", "rock", "sand", "wave", "cloud", "rain", "snow", "wind", "storm", "thunder",
    "lightning", "rainbow", "sun", "moon", "star", "sky", "earth", "fire", "water", "ice",
    "tree", "leaf", "flower", "rose", "tulip", "garden", "meadow", "field", "hill", "cave",
    "cliff", "coast", "shore", "pond", "stream", "glacier", "volcano", "canyon", "oasis", "harbor",
    # food and drink
    "coffee", "tea", "milk", "bread", "rice", "apple", "banana", "orange", "grape", "lemon",
    "melon", "peach", "pear", "plum", "cherry", "mango", "fig", "date", "olive", "honey",
    "sugar", "salt", "pepper", "cheese", "butter", "egg", "cake", "cookie", "pizza", "soup",
    "salad", "carrot", "potato", "tomato", "onion", "garlic", "basil", "mint", "ginger", "almond",
    "walnut", "hazelnut", "peanut", "cashew", "pistachio", "coconut", "quince", "apricot", "kiwi", "berry",
    # home and objects
    "window", "door", "key", "lock", "chair", "table", "bed", "lamp", "mirror", "clock",
    "book", "pen", "pencil", "paper", "box", "bag", "hat", "shoe", "sock", "shirt",
    "coat", "dress", "ring", "watch", "phone", "camera", "radio", "bridge", "ladder", "rope",
    "candle", "bottle", "glass", "plate", "spoon", "fork", "knife", "bowl", "basket", "bucket",
    "broom", "towel", "soap", "comb", "brush", "needle", "thread", "button", "pocket", "wallet",
    # places and travel
    "city", "town", "village", "street", "road", "market", "shop", "school", "house", "home",
    "castle", "tower", "temple", "museum", "library", "station", "airport", "port", "farm", "park",
    "hotel", "camp", "tent", "boat", "ship", "train", "plane", "car", "bus", "bike",
    "rocket", "anchor", "sail", "wheel", "engine", "ticket", "map", "compass", "journey", "voyage",
    # colors and materials
    "red", "blue", "green", "gold", "silver", "copper", "iron", "steel", "bronze", "ivory",
    "amber", "jade", "ruby", "pearl", "crystal", "velvet", "silk", "cotton", "leather", "wood",
    "marble", "granite", "diamond", "emerald", "sapphire", "topaz", "coral", "onyx", "quartz", "linen",
    # actions and qualities
    "swift", "brave", "calm", "bright", "happy", "gentle", "quiet", "rapid", "steady", "clever",
    "bold", "kind", "proud", "free", "wild", "warm", "cool", "fresh", "sweet", "sharp",
    "smooth", "solid", "grand", "noble", "royal", "magic", "golden", "silent", "hidden", "ancient",
    # time, sky and everyday concepts
    "dawn", "dusk", "noon", "night", "morning", "evening", "spring", "summer", "autumn", "winter",
    "season", "harvest", "shadow", "light", "dream", "song", "dance", "story", "poem", "music",
    "drum", "flute", "violin", "guitar", "piano", "trumpet", "harp", "bell", "chorus", "melody",
    # work, tools and ideas
    "hammer", "anvil", "plow", "saddle", "shield", "sword", "arrow", "spear", "crown", "throne",
    "banner", "signal", "beacon", "torch", "lantern", "prism", "magnet", "circuit", "pixel", "vector",
    "atlas", "globe", "orbit", "comet", "meteor", "eclipse", "zenith", "horizon", "equator", "meridian",
    # actions
    "run", "jump", "swim", "climb", "fly", "drive", "ride", "walk", "march", "crawl",
    "leap", "dive", "row", "ski", "skate", "surf", "hunt", "chase", "hide", "seek",
    "bake", "cook", "wash", "clean", "paint", "draw", "sew", "dig", "plant", "grow",
    "fix", "open", "close", "push", "pull", "carry", "lift", "throw", "catch", "kick",
    "spin", "twist", "shake", "smile", "laugh", "shout", "whisper", "listen", "wait", "wander",
    # people and roles
    "farmer", "fisher", "baker", "tailor", "smith", "mason", "sailor", "pilot", "driver", "teacher",
    "doctor", "nurse", "writer", "singer", "dancer", "painter", "hunter", "guard", "soldier", "knight",
    "wizard", "pirate", "captain", "shepherd", "merchant", "banker", "judge", "poet", "monk", "ranger",
    "scout", "chief", "elder", "squire", "baron", "duchess", "prince", "princess", "queen", "king",
    # body
    "hand", "foot", "eye", "ear", "nose", "mouth", "tooth", "tongue", "neck", "shoulder",
    "arm", "leg", "knee", "finger", "thumb", "heart", "bone", "skin", "hair", "beard",
    "brow", "cheek", "chin", "wrist", "ankle", "elbow", "rib", "lung", "vein", "palm",
    # learning and measures
    "lesson", "class", "pupil", "exam", "quiz", "grade", "chalk", "desk", "ruler", "eraser",
    "chart", "graph", "angle", "circle", "square", "triangle", "cube", "sphere", "cone", "meter",
    "liter", "gram", "volt", "lens", "lever", "pulley", "wedge", "screw", "axle", "gear",
    # games and sport
    "goal", "match", "race", "team", "coach", "player", "chess", "dice", "card", "puzzle",
    "riddle", "maze", "trophy", "medal", "champion", "arena", "stadium", "court", "pitch", "racket",
    "ball", "net", "glove", "helmet", "jersey", "sprint", "marathon", "boxing", "fencing", "archery",
    # building and land
    "brick", "clay", "straw", "reed", "bamboo", "cedar", "oak", "pine", "maple", "birch",
    "willow", "poplar", "elm", "tile", "dome", "arch", "vault", "column", "pillar", "beam",
    "rafter", "shingle", "mortar", "cement", "plaster", "thatch", "slate", "flint", "pebble", "boulder",
    "cobble", "gravel", "silt", "loam", "turf", "moss", "fern", "sponge", "basalt", "obsidian",
]


def charset_size(pw: str) -> int:
    size = 0
    if re.search(r"[a-z]", pw):
        size += 26
    if re.search(r"[A-Z]", pw):
        size += 26
    if re.search(r"[0-9]", pw):
        size += 10
    if re.search(r"[^a-zA-Z0-9]", pw):
        size += 33
    return size


def entropy_bits(pw: str) -> float:
    size = charset_size(pw)
    if size == 0:
        return 0.0
    return len(pw) * math.log2(size)


def crack_time_estimate(bits: float) -> str:
    # Assumes a fast guessing attack: 10 billion attempts per second
    guesses_per_second = 10_000_000_000
    seconds = (2 ** bits) / guesses_per_second
    if seconds < 60:
        return "less than a minute"
    if seconds < 3600:
        return f"about {seconds/60:.0f} minutes"
    if seconds < 86400:
        return f"about {seconds/3600:.0f} hours"
    if seconds < 31557600:
        return f"about {seconds/86400:.0f} days"
    years = seconds / 31557600
    if years < 1000:
        return f"about {years:.0f} years"
    return "thousands of years and more — practically unbreakable by guessing"


KEYBOARD_ROWS = [
    "qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890",
    "1qaz", "2wsx", "3edc", "4rfv", "5tgb", "6yhn", "7ujm",
]


def find_keyboard_walk(pw: str):
    """Return a keyboard-walk substring (4+ keys in a row) if present."""
    low = pw.lower()
    for row in KEYBOARD_ROWS:
        for seq in (row, row[::-1]):
            for i in range(len(seq) - 3):
                walk = seq[i:i + 4]
                if walk in low:
                    return walk
    return None


def find_repeated_block(pw: str):
    """Return a repeated block like 'abcabc' or '121212' if present."""
    m = re.search(r"(.{3,})\1", pw) or re.search(r"(.{2})\1\1", pw)
    return m.group(0) if m else None


def has_date_suffix(pw: str) -> bool:
    """True if the password ends with a year or a full date — attackers try these early."""
    return bool(
        re.search(r"(19|20)\d{2}$", pw)
        or re.search(r"\d{1,2}[/.\-]\d{1,2}[/.\-](\d{2}|\d{4})$", pw)
    )


# Leet-speak decoding, the way cracking tools normalize a password before
# comparing it against their dictionaries: P@ssw0rd -> password.
LEET_DECODE = str.maketrans({
    "@": "a", "4": "a", "3": "e", "1": "i", "!": "i", "0": "o",
    "$": "s", "5": "s", "7": "t", "+": "t",
})


def normalize_disguise(pw: str) -> str:
    """Undo the classic disguises: case, leet-speak, trailing digits/symbols."""
    core = re.sub(r"[^A-Za-z]+$", "", pw)          # strip trailing digits/symbols
    core = re.sub(r"^[^A-Za-z]+", "", core)        # and leading decoration
    return core.lower().translate(LEET_DECODE)


def find_disguised_word(pw: str):
    """Return the common word this password is merely a disguise of, or None.

    Catches P@ssw0rd, M0nkey!, Ahmed2024: after undoing leet-speak and
    stripping the trailing digits/year/symbols, the whole password reduces
    to one common password or one common English word. A genuinely strong
    password that merely contains a word among other material (such as a
    multi-word passphrase) is NOT flagged.
    """
    if pw.lower() in COMMON_PASSWORDS:
        return None  # already reported as a common password itself
    core = normalize_disguise(pw)
    if len(core) >= 4 and core.isalpha() and (core in COMMON_PASSWORDS or core in WORDLIST):
        return core
    # A common password buried under a little extra decoration, e.g. xP@ssw0rd99
    normalized = pw.lower().translate(LEET_DECODE)
    for word in COMMON_PASSWORDS:
        if len(word) >= 5 and word.isalpha() and word in normalized \
                and len(normalized) <= len(word) + 4:
            return word
    return None


def find_name_year(pw: str):
    """Return (base, year) for a name/word + year pattern like Karim1998!, or None."""
    m = re.fullmatch(r"([A-Za-z]{3,})((?:19|20)\d{2})[^A-Za-z0-9]?", pw)
    if not m:
        return None
    base, year = m.group(1), m.group(2)
    # A capitalised base reads as a name; a known word reads as word+year.
    if base[0].isupper() or base.lower() in COMMON_PASSWORDS or base.lower() in WORDLIST:
        return base, year
    return None


def evaluate_password(pw: str) -> dict:
    """Pure evaluation logic, separated from printing so it can be tested."""
    problems = []
    tips = []

    if pw.lower() in COMMON_PASSWORDS:
        problems.append("This is one of the most common leaked passwords in the world — any attacker will try it first!")
    if len(pw) < 8:
        problems.append("Too short (fewer than 8 characters).")
    elif len(pw) < 12:
        tips.append("Current length is acceptable, but 12+ characters is much stronger.")
    if not re.search(r"[a-z]", pw):
        tips.append("Add lowercase letters (a-z).")
    if not re.search(r"[A-Z]", pw):
        tips.append("Add uppercase letters (A-Z).")
    if not re.search(r"[0-9]", pw):
        tips.append("Add digits.")
    if not re.search(r"[^a-zA-Z0-9]", pw):
        tips.append("Add symbols such as ! @ # $.")
    if re.search(r"(.)\1\1", pw):
        problems.append("A character is repeated 3 or more times in a row — this weakens it.")
    if re.search(r"(012|123|234|345|456|567|678|789|890|abc)", pw.lower()):
        problems.append("Contains a predictable sequence (such as 123 or abc) — easy to guess.")
    walk = find_keyboard_walk(pw)
    if walk:
        problems.append(f"Contains a keyboard walk ('{walk}') — keys pressed in a row are among the first patterns attackers try.")
    block = find_repeated_block(pw)
    if block:
        problems.append(f"Contains a repeated block ('{block}') — repeating a chunk adds length without adding real strength.")
    disguised = find_disguised_word(pw)
    name_year = find_name_year(pw)
    if disguised:
        problems.append(f"Disguised common word: underneath the leet-speak/digits this is just '{disguised}' — cracking tools undo exactly this disguise, so it adds almost no protection.")
    elif name_year:
        base, year = name_year
        problems.append(f"Name/word + year pattern ('{base}' + {year}) — attackers try every name and word with every year automatically.")
    if has_date_suffix(pw) and not disguised and not name_year:
        problems.append("Ends with a year/date — dictionary attacks append years automatically, so this adds almost no protection.")

    bits = entropy_bits(pw)
    # Penalize the score: a disguised common word is guessed as fast as the
    # plain word, no matter how large the raw entropy calculation looks.
    if disguised:
        bits = min(bits, 28.0)
    elif name_year:
        bits = min(bits, 35.0)
    if bits < 40:
        level = "WEAK"
    elif bits < 60:
        level = "MEDIUM"
    elif bits < 80:
        level = "STRONG"
    else:
        level = "EXCELLENT"

    return {
        "length": len(pw),
        "bits": bits,
        "level": level,
        "crack_time": crack_time_estimate(bits),
        "problems": problems,
        "tips": tips,
        "disguised_word": disguised,
    }


def edit_distance(a: str, b: str) -> int:
    """Levenshtein distance: how many single-character edits turn a into b."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(
                previous[j] + 1,                    # delete
                current[j - 1] + 1,                 # insert
                previous[j - 1] + (ca != cb),       # substitute (or match)
            ))
        previous = current
    return previous[-1]


def compare_similarity(first: str, second: str) -> dict:
    """Pure similarity logic: is the second password just a tweak of the first?

    Reuse is dangerous even with small edits: when one site leaks, attackers
    do not only replay the exact password elsewhere (credential stuffing) —
    they also try its mutations: changed year, added digit, capitalised,
    leet-swapped. This check measures that closeness locally; neither
    password is stored or sent anywhere.
    """
    reasons = []
    if not first or not second:
        return {"verdict": "UNKNOWN", "similarity": 0.0, "edit_distance": None,
                "reasons": ["One of the passwords is empty — nothing to compare."]}
    if first == second:
        return {"verdict": "IDENTICAL", "similarity": 1.0, "edit_distance": 0,
                "reasons": ["The two passwords are exactly the same."]}

    distance = edit_distance(first, second)
    similarity = 1 - distance / max(len(first), len(second))

    # Same core once the classic disguises are undone (case, leet-speak,
    # trailing digits/year/symbols): Ahmed2024 vs 4hm3d2025 and friends.
    # Leet-decode BEFORE stripping leading decoration, so the "4" in
    # "4hm3d" survives as the "a" it disguises.
    def similarity_core(pw: str) -> str:
        core = re.sub(r"[^A-Za-z]+$", "", pw)
        core = core.lower().translate(LEET_DECODE)
        return re.sub(r"^[^a-z]+|[^a-z]+$", "", core)

    core_first, core_second = similarity_core(first), similarity_core(second)
    same_core = bool(core_first) and core_first == core_second
    if same_core:
        reasons.append(
            f"Same core word ('{core_first}') once capitalisation, leet-speak "
            "and trailing digits/year are undone — exactly the mutations "
            "attackers try first after a leak.")
    if first.lower() == second.lower():
        reasons.append("Only the capitalisation differs.")
    strip_digits = lambda pw: re.sub(r"\d+$", "", pw)
    if strip_digits(first) == strip_digits(second) and first != second:
        reasons.append("Only the trailing number/year differs.")
    if distance == 1:
        reasons.append("Only one character was changed, added or removed.")
    elif distance == 2:
        reasons.append("Only two characters differ.")
    # A long shared start means the second password grew out of the first.
    prefix = 0
    for ca, cb in zip(first, second):
        if ca != cb:
            break
        prefix += 1
    if prefix >= 4 and prefix >= 0.6 * min(len(first), len(second)):
        reasons.append(f"They share the same first {prefix} characters.")

    if same_core or similarity >= 0.8:
        verdict = "TOO SIMILAR"
    elif similarity >= 0.6:
        verdict = "SIMILAR"
    else:
        verdict = "DIFFERENT"
    return {"verdict": verdict, "similarity": similarity,
            "edit_distance": distance, "reasons": reasons}


def check_similarity(first: str, second: str) -> None:
    r = compare_similarity(first, second)
    print("\n=== Similarity result ===")
    print(f"Verdict: {r['verdict']}  (similarity {r['similarity']:.0%}"
          + (f", {r['edit_distance']} edit(s) apart)" if r["edit_distance"] is not None else ")"))
    for reason in r["reasons"]:
        print(f"  - {reason}")
    if r["verdict"] in ("IDENTICAL", "TOO SIMILAR"):
        print("\nTreat these as the SAME password. If one site leaks, the other")
        print("falls with it: attackers replay leaked passwords on other sites")
        print("and automatically try small mutations like these. Use a truly")
        print("unrelated password per account (a password manager makes this easy).")
    elif r["verdict"] == "SIMILAR":
        print("\nThese are close relatives. A leak of one gives an attacker a")
        print("big head start on the other — prefer unrelated passwords per account.")
    elif r["verdict"] == "DIFFERENT":
        print("\nNo meaningful resemblance — this is what 'a different password")
        print("for every account' should look like. Keep 2FA on as well.")


def check_password(pw: str) -> None:
    r = evaluate_password(pw)
    print("\n=== Check result ===")
    print(f"Length: {r['length']} characters")
    print(f"Estimated strength: {r['bits']:.0f} bits — {r['level']}")
    print(f"Estimated crack time (fast guessing): {r['crack_time']}")
    if r["problems"]:
        print("\nProblems to fix:")
        for p in r["problems"]:
            print(f"  x {p}")
    if r["tips"]:
        print("\nTips to strengthen it:")
        for t in r["tips"]:
            print(f"  - {t}")
    if not r["problems"] and not r["tips"]:
        print("\nNo issues found — this password is well built. Remember: never reuse it on another site!")
    print("\nNote: this only evaluates the password's structure. Real safety = a strong password + a unique one per account + two-factor authentication.")


# Look-alike characters that are easy to misread or mistype when a password
# has to be read aloud, copied from paper, or typed on another keyboard:
# zero vs capital O, one vs lowercase L vs capital i, and the pipe/backtick.
AMBIGUOUS_CHARACTERS = "0O1lI|`"


def generate_password(length: int = 16, avoid_ambiguous: bool = False) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    if avoid_ambiguous:
        alphabet = "".join(c for c in alphabet if c not in AMBIGUOUS_CHARACTERS)
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if (re.search(r"[a-z]", pw) and re.search(r"[A-Z]", pw)
                and re.search(r"[0-9]", pw) and re.search(r"[^a-zA-Z0-9]", pw)):
            return pw


def generate_phrase(words: int = 4, separator: str = "-") -> str:
    # Words are drawn WITHOUT repetition, so every word adds full entropy.
    # More words = a longer, stronger passphrase; the separator is whatever
    # the user finds easiest to type (default "-").
    parts = random.SystemRandom().sample(WORDLIST, words)
    return separator.join(parts) + str(secrets.randbelow(90) + 10)


def parse_int(value: str, name: str, example: str = "generate 16 3"):
    """Parse an integer argument; return None and print a friendly error if invalid."""
    try:
        return int(value)
    except (TypeError, ValueError):
        print(f"Error: {name} must be a number (you typed: {value!r}). Example: {example}")
        return None


def main() -> None:
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return
    cmd = args[0]
    if cmd == "check":
        pw = getpass.getpass("Type the password to check (it will stay hidden): ")
        if pw:
            check_password(pw)
        else:
            print("No password was entered.")
    elif cmd == "similar":
        # Both passwords are typed hidden and compared locally only.
        first = getpass.getpass("Type the first password (it will stay hidden): ")
        second = getpass.getpass("Type the second password (it will stay hidden): ")
        if first and second:
            check_similarity(first, second)
        else:
            print("Both passwords are needed for the comparison.")
    elif cmd == "generate":
        avoid_ambiguous = "--no-ambiguous" in args
        positional = [a for a in args[1:] if a != "--no-ambiguous"]
        if any(a.startswith("-") for a in positional):
            print("Error: unknown option. The only generate option is --no-ambiguous. "
                  "Example: generate 20 5 --no-ambiguous")
            return
        length = parse_int(positional[0], "length") if positional else 16
        if length is None:
            return
        count = parse_int(positional[1], "count") if len(positional) > 1 else 1
        if count is None:
            return
        if length < 12:
            print("The safe minimum length is 12 — generating at length 12.")
            length = 12
        if length > MAX_LENGTH:
            print(f"The maximum length is {MAX_LENGTH} — generating at length {MAX_LENGTH}.")
            length = MAX_LENGTH
        if count < 1:
            print("Error: count must be at least 1.")
            return
        if count > MAX_COUNT:
            print(f"The maximum count is {MAX_COUNT} — generating {MAX_COUNT} passwords.")
            count = MAX_COUNT
        for _ in range(count):
            print(generate_password(length, avoid_ambiguous=avoid_ambiguous))
        if avoid_ambiguous:
            print("(Generated without look-alike characters: no 0/O, 1/l/I or | — "
                  "safe to read aloud or copy by hand.)")
    elif cmd == "phrase":
        words = parse_int(args[1], "words", "phrase 6 _") if len(args) > 1 else 4
        if words is None:
            return
        separator = args[2] if len(args) > 2 else "-"
        if words < MIN_PHRASE_WORDS:
            print(f"The safe minimum is {MIN_PHRASE_WORDS} words — generating {MIN_PHRASE_WORDS} words.")
            words = MIN_PHRASE_WORDS
        if words > MAX_PHRASE_WORDS:
            print(f"The maximum is {MAX_PHRASE_WORDS} words — generating {MAX_PHRASE_WORDS} words.")
            words = MAX_PHRASE_WORDS
        if len(separator) > MAX_SEPARATOR_LENGTH:
            print(f"Error: separator must be at most {MAX_SEPARATOR_LENGTH} characters (you typed: {separator!r}). Example: phrase 6 _")
            return
        print(generate_phrase(words, separator))
        print("A passphrase: easy to remember, hard to guess. Swap one or two words for your own to make it fully personal.")
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
