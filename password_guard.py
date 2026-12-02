#!/usr/bin/env python3
"""
Password Guard
A 100% local tool: evaluates password strength and generates strong passwords.
It never connects to the internet and never stores the passwords you check.

Usage:
  python3 password_guard.py check          # check a password (typed hidden)
  python3 password_guard.py generate       # generate a strong password (16 chars)
  python3 password_guard.py generate 20 5  # generate 5 passwords, 20 chars each
  python3 password_guard.py phrase         # generate an easy-to-remember passphrase
"""
import getpass
import math
import re
import secrets
import string
import sys

# A small sample of the world's most common leaked passwords — for warning only
COMMON_PASSWORDS = {
    "123456", "123456789", "12345678", "password", "qwerty", "111111",
    "123123", "abc123", "password1", "1234567", "12345", "1234567890",
    "admin", "letmein", "welcome", "monkey", "dragon", "football",
    "iloveyou", "master", "sunshine", "ashley", "michael", "ninja",
    "mustang", "password123", "ahmed", "mohamed", "egypt", "cairo",
}

WORDLIST = [
    "river", "falcon", "desert", "pyramid", "coffee", "window",
    "garden", "silver", "orange", "planet", "bridge", "candle",
    "harbor", "meadow", "rocket", "saffron", "tiger", "velvet",
    "walnut", "zephyr", "anchor", "breeze", "copper", "dolphin",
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


def check_password(pw: str) -> None:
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
    if re.search(r"(012|123|234|345|456|567|678|789|890|abc|qwerty)", pw.lower()):
        problems.append("Contains a predictable sequence (such as 123, abc or qwerty) — easy to guess.")

    bits = entropy_bits(pw)
    if bits < 40:
        level = "WEAK"
    elif bits < 60:
        level = "MEDIUM"
    elif bits < 80:
        level = "STRONG"
    else:
        level = "EXCELLENT"

    print("\n=== Check result ===")
    print(f"Length: {len(pw)} characters")
    print(f"Estimated strength: {bits:.0f} bits — {level}")
    print(f"Estimated crack time (fast guessing): {crack_time_estimate(bits)}")
    if problems:
        print("\nProblems to fix:")
        for p in problems:
            print(f"  x {p}")
    if tips:
        print("\nTips to strengthen it:")
        for t in tips:
            print(f"  - {t}")
    if not problems and not tips:
        print("\nNo issues found — this password is well built. Remember: never reuse it on another site!")
    print("\nNote: this only evaluates the password's structure. Real safety = a strong password + a unique one per account + two-factor authentication.")


def generate_password(length: int = 16) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if (re.search(r"[a-z]", pw) and re.search(r"[A-Z]", pw)
                and re.search(r"[0-9]", pw) and re.search(r"[^a-zA-Z0-9]", pw)):
            return pw


def generate_phrase(words: int = 4) -> str:
    parts = [secrets.choice(WORDLIST) for _ in range(words)]
    return "-".join(parts) + str(secrets.randbelow(90) + 10)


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
    elif cmd == "generate":
        length = int(args[1]) if len(args) > 1 else 16
        count = int(args[2]) if len(args) > 2 else 1
        if length < 12:
            print("The safe minimum length is 12 — generating at length 12.")
            length = 12
        for _ in range(count):
            print(generate_password(length))
    elif cmd == "phrase":
        print(generate_phrase())
        print("A passphrase: easy to remember, hard to guess. Swap one or two words for your own to make it fully personal.")
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
