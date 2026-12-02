#!/usr/bin/env python3
"""
Password Guard — حارس كلمات السر
أداة محلية 100%: تقيّم قوة كلمة السر، وتولّد كلمات سر قوية.
لا ترسل أي شيء إلى الإنترنت، ولا تحفظ كلمات السر التي تفحصها.

الاستخدام:
  python3 password_guard.py check          # فحص كلمة سر (تُكتب بشكل مخفي)
  python3 password_guard.py generate       # توليد كلمة سر قوية (16 حرفاً)
  python3 password_guard.py generate 20 5  # توليد 5 كلمات سر، طول كل واحدة 20
  python3 password_guard.py phrase         # توليد عبارة سر سهلة الحفظ
"""
import getpass
import math
import re
import secrets
import string
import sys

# عينة صغيرة من أشهر كلمات السر المسربة في العالم — للتنبيه فقط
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
    # افتراض هجوم تخمين سريع: 10 مليارات محاولة في الثانية
    guesses_per_second = 10_000_000_000
    seconds = (2 ** bits) / guesses_per_second
    if seconds < 60:
        return "أقل من دقيقة"
    if seconds < 3600:
        return f"حوالي {seconds/60:.0f} دقيقة"
    if seconds < 86400:
        return f"حوالي {seconds/3600:.0f} ساعة"
    if seconds < 31557600:
        return f"حوالي {seconds/86400:.0f} يوم"
    years = seconds / 31557600
    if years < 1000:
        return f"حوالي {years:.0f} سنة"
    return "آلاف السنين وأكثر — عملياً غير قابلة للكسر بالتخمين"


def check_password(pw: str) -> None:
    problems = []
    tips = []

    if pw.lower() in COMMON_PASSWORDS:
        problems.append("هذه الكلمة من أشهر كلمات السر المسربة في العالم — أي مخترق سيجربها أولاً!")
    if len(pw) < 8:
        problems.append("قصيرة جداً (أقل من 8 أحرف).")
    elif len(pw) < 12:
        tips.append("الطول الحالي مقبول، لكن 12 حرفاً فأكثر أقوى بكثير.")
    if not re.search(r"[a-z]", pw):
        tips.append("أضف حروفاً صغيرة (a-z).")
    if not re.search(r"[A-Z]", pw):
        tips.append("أضف حروفاً كبيرة (A-Z).")
    if not re.search(r"[0-9]", pw):
        tips.append("أضف أرقاماً.")
    if not re.search(r"[^a-zA-Z0-9]", pw):
        tips.append("أضف رموزاً مثل ! @ # $.")
    if re.search(r"(.)\1\1", pw):
        problems.append("يوجد حرف مكرر 3 مرات متتالية أو أكثر — هذا يضعفها.")
    if re.search(r"(012|123|234|345|456|567|678|789|890|abc|qwerty)", pw.lower()):
        problems.append("يوجد تسلسل متوقع (مثل 123 أو abc أو qwerty) — سهل التخمين.")

    bits = entropy_bits(pw)
    if bits < 40:
        level = "ضعيفة 🔴"
    elif bits < 60:
        level = "متوسطة 🟡"
    elif bits < 80:
        level = "قوية 🟢"
    else:
        level = "ممتازة 🏆"

    print("\n=== نتيجة الفحص ===")
    print(f"الطول: {len(pw)} حرف")
    print(f"القوة التقديرية: {bits:.0f} بت — {level}")
    print(f"زمن الكسر التقديري بالتخمين السريع: {crack_time_estimate(bits)}")
    if problems:
        print("\nمشاكل لازم تتصلح:")
        for p in problems:
            print(f"  ✗ {p}")
    if tips:
        print("\nنصائح للتقوية:")
        for t in tips:
            print(f"  • {t}")
    if not problems and not tips:
        print("\nلا توجد ملاحظات — كلمة سر سليمة البنية. تذكّر: لا تعيد استخدامها في موقع آخر!")
    print("\nملحوظة: هذا تقييم لبنية كلمة السر فقط. الأمان الحقيقي = كلمة قوية + مختلفة لكل حساب + تحقق بخطوتين.")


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
        pw = getpass.getpass("اكتب كلمة السر للفحص (لن تظهر أثناء الكتابة): ")
        if pw:
            check_password(pw)
        else:
            print("لم تُكتب أي كلمة سر.")
    elif cmd == "generate":
        length = int(args[1]) if len(args) > 1 else 16
        count = int(args[2]) if len(args) > 2 else 1
        if length < 12:
            print("الحد الأدنى الآمن للطول هو 12 — سأولّد بطول 12.")
            length = 12
        for _ in range(count):
            print(generate_password(length))
    elif cmd == "phrase":
        print(generate_phrase())
        print("عبارة سر: سهلة الحفظ، صعبة التخمين. بدّل كلمة أو اثنتين بكلمات من عندك لتصبح خاصة بك تماماً.")
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
