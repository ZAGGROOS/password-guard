# 🔐 Password Guard — حارس كلمات السر

> **Password Guard** is a free, offline Python tool that checks password strength (entropy, common-password and pattern detection, crack-time estimate) and generates strong random passwords and memorable passphrases. No dependencies, no internet, nothing is stored or sent anywhere.

**Topics:** `password-security` `cybersecurity` `python` `password-generator` `infosec` `security-tools`

أداة بسيطة تعمل على جهازك **محلياً 100%** (من دون أي اتصال بالإنترنت):

- **تفحص** قوة أي كلمة سر وتشرح لك نقاط ضعفها بلغة بسيطة
- **تولّد** كلمات سر قوية عشوائية، أو «عبارات سر» سهلة الحفظ

## لماذا؟

أشهر سبب لاختراق الحسابات هو كلمات سر ضعيفة أو مكررة بين المواقع.
هذه الأداة تعلّمك عملياً ما الذي يجعل كلمة السر قوية، وتساعدك تبني عادة سليمة.

## التشغيل

تحتاج Python 3 فقط — من دون أي مكتبات خارجية.

```bash
# فحص كلمة سر (ستكتبها بشكل مخفي ولن تُحفظ في أي مكان)
python3 password_guard.py check

# توليد كلمة سر قوية (16 حرفاً)
python3 password_guard.py generate

# توليد 5 كلمات سر، طول كل واحدة 20 حرفاً
python3 password_guard.py generate 20 5

# توليد عبارة سر سهلة الحفظ
python3 password_guard.py phrase
```

## ماذا يفحص؟

- الطول وتنوع الأحرف (صغيرة/كبيرة/أرقام/رموز) وحساب القوة بالبت (Entropy)
- هل هي من أشهر كلمات السر المسربة عالمياً؟
- أنماط سهلة التخمين: تسلسلات مثل `123` و`qwerty`، وتكرار الحروف
- تقدير زمن كسرها بهجوم تخمين سريع

## قواعد الأمان الذهبية

1. كلمة سر **مختلفة لكل حساب** — تسريب موقع واحد لا يفتح بقية حساباتك
2. الطول أهم من التعقيد: 14 حرفاً فأكثر هدف ممتاز
3. فعّل **التحقق بخطوتين (2FA)** دائماً
4. استخدم مدير كلمات سر بدلاً من حفظها في الملاحظات أو الذاكرة

## تنبيه

هذه أداة تعليمية دفاعية. تقييمها تقدير لبنية كلمة السر، وليس ضماناً مطلقاً للأمان.

## الرخصة

MIT — استخدمها وعدّلها وانشرها بحرية مع ذكر المصدر.
