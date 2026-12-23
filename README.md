# Password Guard

> **Password Guard** is a free, offline Python tool that checks password strength (entropy, common-password and pattern detection, crack-time estimate) and generates strong random passwords and memorable passphrases. No dependencies, no internet, nothing is stored or sent anywhere.

**Topics:** `password-security` `cybersecurity` `python` `password-generator` `infosec` `security-tools`

A simple tool that runs **100% locally** on your machine (no internet connection):

- **Checks** the strength of any password and explains its weaknesses in plain language
- **Generates** strong random passwords, or easy-to-remember passphrases

## Why?

The most common reason accounts get hacked is weak or reused passwords.
This tool teaches you, hands-on, what makes a password strong — and helps you build the habit.

## Usage

You only need Python 3 — no external libraries.

```bash
# Check a password (typed hidden, never stored anywhere)
python3 password_guard.py check

# Generate a strong password (16 characters)
python3 password_guard.py generate

# Generate 5 passwords, 20 characters each
python3 password_guard.py generate 20 5

# Generate an easy-to-remember passphrase
python3 password_guard.py phrase

# Passphrase with 6 words and "_" as the separator (words: 3-10)
python3 password_guard.py phrase 6 _
```

## What does it check?

- Length and character variety (lowercase / uppercase / digits / symbols) and entropy in bits
- Whether it is one of the world's most common leaked passwords
- Easy-to-guess patterns: sequences like `123`, keyboard walks like `qwerty` or `1qaz`, repeated characters and repeated blocks like `abcabc`
- Year/date endings (such as `...2024`) — dictionary attacks append years automatically
- **Disguised common words** — `P@ssw0rd`, `M0nkey!` or `Ahmed2024` are just one common word under leet-speak/digits; cracking tools undo that disguise, so the score is penalized accordingly. Name/word + year patterns (such as `Karim1998!`) are flagged too
- An estimate of how long a fast guessing attack would take to crack it

Generation is safety-bounded: length is clamped to 12–128 characters and count to at most 100, so a typo can never produce a giant output.

## Passphrases

`phrase` builds a passphrase from **590 common English words**, drawn **without repetition** — about 37 bits of entropy from the words alone, plus a trailing number. Choose the word count (3–10, default 4) and the separator (default `-`): `python3 password_guard.py phrase 6 _` gives a longer, stronger passphrase such as `seek_iron_shop_baker_wolf_banker57`.

## Testing

```bash
python3 -m unittest -v
```

## Golden rules of password safety

1. A **different password for every account** — a leak on one site must not open the rest
2. Length beats complexity: 14+ characters is an excellent target
3. Always enable **two-factor authentication (2FA)**
4. Use a password manager instead of notes or memory

## Disclaimer

This is an educational, defensive tool. Its score is an estimate of a password's structure, not an absolute guarantee of safety.

## License

MIT — use it, modify it and share it freely with attribution.
