# تقسيم الشغل: كل محاضرة، مين مسؤول، وكل المطلوب فيها

## الفكرة في سطرين

- **الكود معمول في مكان واحد** (نورسين + Claude)، عشان الموقع برنامج واحد، ولو 4 أشخاص عدّلوا نفس الملفات في يومين هنضيّع الوقت في التعارضات.
- **كل محاضرة ليها مسؤول واحد** بيفهمها، ويكتب جزءها في التقرير، ويعمل الـ slides بتاعتها، ويرد عليها في المناقشة. والدرجة **فردية**، فكل واحد لازم يعرف يشرح محاضراته من الكود نفسه.

## مين مسؤول عن إيه

| المسؤول | المحاضرات | جاهزة إمتى (الكود + ملف الشرح) |
|---|---|---|
| **نورسين** | **5** (SDLC والفحص) + **6** (الحسابات والتشفير) | 6: النهارده بالليل · 5: بكرة الضهر |
| **عضو 1** | **3** (الـ Input) + **8** (هجمات الويب) | 3: النهارده بالليل · 8: بكرة الصبح |
| **عضو 2** | **7** (الملفات) + **9** (الموارد والـ Malware) | بكرة الصبح |
| **عضو 3** | **4** (الذاكرة وتمرين الـ C) + **عرض الموقع** (Functionality) | بكرة الصبح |

## كل مسؤول يعمل إيه في محاضراته

1. **النهارده، من غير ما يستنى الكود:** الجزء النظري: الهجمة إيه، وبتحصل إزاي، ومبادئ المحاضرة. من المحاضرة نفسها.
2. **أول ما ملف الشرح PDF بتاع الـ step يوصله:**
    - يكمّل جزءه في **التقرير التقني**: إحنا حمينا إزاي، وفين في الكود (اسم الملف والسطر)، و screenshot، والـ test اللي بيثبت.
    - يملا صفوف محاضراته في **تقرير الـ Security Testing** (الجدول تحت فيه الأعمدة).
3. **Slide أو 2 لكل محاضرة:** الكود الضعيف جنب الكود الآمن، زي ما الدكتور بيشرح.
4. **يجرب بإيده** الهجمات بتاعة محاضراته على الموقع، عشان يعرف يعملها قدام الدكتور.
5. **يذاكر الأسئلة المتوقعة** اللي في آخر ملف الشرح.

**ممنوع:** حد يعدّل في الكود أو يرفع على GitHub من غير ما يكلم نورسين الأول.

---

## الـ Checklist: كل محاضرة وكل المطلوب فيها

العمود الأول هو كلام الدكتور في الـ assignment. لازم **كل سطر** يبقى ليه مكان في الكود و test. ☐ يعني لسه، ◐ يعني جزء منه خلص، ✅ يعني خلص.

### محاضرة 3: Input Validation & Defensive Programming (عضو 1)

| المطلوب من الدكتور | إحنا بنعمله إزاي | Step | الحالة |
|---|---|---|---|
| Client + server validation | نفس القواعد في الـ HTML وعلى السيرفر، والسيرفر هو اللي بيقرر | 2، 3 | ☐ |
| Allow lists | الـ ID: 8 أرقام بس · الإيميل: `@rst.edu.eg` بس · الاسم: حروف بس | 2 | ☐ |
| Type, format, length, range | مدة الامتحان 5–180 · الدرجة 0–100 · الإجابة 1–4 | 3 | ☐ |
| Reject malformed input | 400 + رسالة آمنة، من غير ما نرجّع كلام اليوزر | 2، 3 | ☐ |
| Secure exception handling | صفحة خطأ برقم مرجع، والتفاصيل في الـ log بس | 1 | ✅ |
| Injection prevention | `?` في كل query | 1 | ✅ |
| Defensive programming | timeout، وقواعد CHECK في الـ database كخط دفاع تاني | 1 | ✅ |
| Milestone #3 | **جدول كل مصادر الـ input** وقاعدة كل واحد (في التقرير) | تقرير | ☐ |

**Tests:** ID فيه حروف مرفوض · مدة `-5` و `99999` مرفوضة · خطأ في السيرفر من غير stack trace · اسم فيه `<script>` مرفوض.

**الـ Demo:** نلغي الـ validation بتاعة البراوزر من الـ DevTools، والسيرفر برضه يرفض.

### محاضرة 4: Buffer Overflow & Memory Safety (عضو 3)

| المطلوب من الدكتور | إحنا بنعمله إزاي | Step | الحالة |
|---|---|---|---|
| Input length & buffer size limits | حد أقصى لكل خانة + 5 ميجا لأي طلب | 1، 2 | ◐ |
| Array & index boundary checks | رقم السؤال لازم بين 0 وعدد الأسئلة | 3 | ☐ |
| Integer overflow prevention | الأرقام الكبيرة جدًا مرفوضة قبل ما تتحفظ | 3 | ☐ |
| Secure allocation & resource management | الملفات بتتقري على أجزاء، وكل اتصال بيتقفل | 1، 4 | ◐ |
| Memory leaks & memory disclosure | debug مقفول، ومفيش تفاصيل ذاكرة في أي رد | 1 | ✅ |
| **تمرين C/C++ (إجباري لأننا Python)** | 3 برامج: ضعيف ومصلّح، و ASan بيمسك الضعيف | 6 | ☐ |
| Milestone #4 | شرح الثغرة والـ exploit والتصليح لكل برنامج | 6 | ☐ |

**Tests:** سؤال رقم `-1` و `9999` مرفوض · قيمة 1 ميجا في خانة مرفوضة · رقم `9223372036854775808` مرفوض · ASan بيمسك البرامج الضعيفة، والمصلّحة شغالة نظيف.

**الـ Demo:** نشغّل البرنامج الضعيف ونشوف ASan بيصرخ، وبعدين المصلّح.

**عضو 3 يشغّل التمرين بنفسه** على جهازه بأمر واحد (`make`)، عشان يعرف يعمله في المناقشة.

### محاضرة 5: Secure SDLC & Security Testing (نورسين)

| المطلوب من الدكتور | إحنا بنعمله إزاي | Step | الحالة |
|---|---|---|---|
| Security requirements | SR-01 لحد SR-xx | تقرير | ◐ |
| Assets, threats, vulnerabilities, trust boundaries | ليستة الـ assets + رسمة الـ trust boundaries | 7 | ☐ |
| STRIDE threat model | جدول STRIDE + درجة الخطر (likelihood × impact) | 7 | ☐ |
| SAST | Bandit | فحص | ☐ |
| DAST | OWASP ZAP على الموقع وهو شغال | فحص | ☐ |
| SCA | pip-audit | فحص | ☐ |
| Document & fix vulnerabilities | كل مشكلة: اتلاقت فين، اتصلحت إزاي، اتفحصت تاني | فحص | ☐ |
| Continuous improvement | فحص **قبل** وفحص **بعد**، والأرقام بينهم | فحص | ☐ |
| أرقام الدكتور (كانت في الميدترم) | detection rate · FPR · MTTR · defect density/KLOC | فحص | ☐ |

**Tests:** Bandit قبل وبعد · pip-audit من غير مكتبات فيها ثغرات · ZAP والمشاكل اتصلحت أو اتشرحت · fuzz بـ 200 input عشوائي من غير أي 500.

**الـ Demo:** جدول قبل/بعد بالأرقام.

### محاضرة 6: Secure Authentication & Cryptography (نورسين)

| المطلوب من الدكتور | إحنا بنعمله إزاي | Step | الحالة |
|---|---|---|---|
| Secure registration & login | Sign up للطالب بس، والدور السيرفر بيحدده | 2 | ☐ |
| Password policy | 12 حرف على الأقل + ليستة باسوردات مشهورة ممنوعة | 2 | ☐ |
| Hashing & salting | bcrypt، و salt مختلف لكل يوزر | 1 | ✅ |
| MFA | كود Google Authenticator للدكتور والأدمن | 2 | ☐ |
| RBAC | كل صفحة بتشيك على الدور في السيرفر | 2 | ☐ |
| Secure sessions, expiry, logout | session جديدة مع كل login · 30 دقيقة · Logout بيلغيها | 2 | ☐ |
| Rate limiting (brute force) | قفل 15 دقيقة بعد 5 محاولات غلط | 2 | ☐ |
| Encryption of sensitive data | الأسئلة متشفرة بـ AES في الـ database | 5 | ☐ |
| Key management | المفاتيح برا الكود وبرا GitHub + طريقة تغييرها مكتوبة | 1، 5 | ◐ |
| HTTPS & secure cookies | شهادة محلية + `Secure` و `HttpOnly` و `SameSite` | 1 | ✅ |

**Tests:** نفس الباسورد بيطلع hash مختلف · المحاولة السادسة مقفولة · طالب يفتح صفحة دكتور = 403 · الـ session بتتغير بعد الـ login · دكتور من غير الكود ميدخلش · الأسئلة في الـ database مش مقرية.

**الـ Demo:** دخول دكتور بكود من الموبايل، وبعدين نفتح الـ database ونوري الأسئلة متشفرة.

### محاضرة 7: Secure File Handling & OS Security (عضو 2)

| المطلوب من الدكتور | إحنا بنعمله إزاي | Step | الحالة |
|---|---|---|---|
| Secure upload & download | الدكتور يرفع PDF الامتحان، والطالب يرفع ورقة إجابة | 4 | ☐ |
| Extension, content type, size | `.pdf` بس · المحتوى يبدأ بـ `%PDF-` · 5 ميجا بالكتير | 4 | ☐ |
| Safe file names & storage | اسم عشوائي، والملف برا فولدر الموقع | 4 | ☐ |
| Path traversal | `realpath` والتأكد إن المسار جوه فولدر الملفات | 4 | ☐ |
| File access permissions | صلاحية `600` + كل واحد يحمّل ملفاته بس | 4 | ☐ |
| Least privilege | الموقع شغال كيوزر عادي، والتقارير بتفتح الـ database للقراءة بس | 4 | ☐ |
| Secure temporary files | `mkstemp` | 4 | ☐ |
| TOCTOU | نفحص ونستخدم نفس الملف المفتوح، ونقله في خطوة واحدة (`os.replace`) | 4 | ☐ |
| Unauthorized access & execution | الملف بينزل كـ attachment ومبيتشغلش أبدًا | 4 | ☐ |

**Tests:** `shell.php` متسمي `exam.pdf` مرفوض · تحميل `../../app.py` مرفوض · ملف 6 ميجا = 413 · طالب يحمّل ورقة طالب تاني = 403.

**الـ Demo:** نغيّر اسم script لـ `.pdf` ونرفعه، والموقع يرفضه ويسجّل المحاولة.

### محاضرة 8: Web Security & Injection Prevention (عضو 1)

| المطلوب من الدكتور | إحنا بنعمله إزاي | Step | الحالة |
|---|---|---|---|
| Parameterized queries | `?` في كل query | 1 | ✅ |
| OS command injection | مفيش shell خالص، ولو اتشغل برنامج يبقى بليستة arguments | 5 | ☐ |
| XSS + context-aware encoding | Jinja2 بيـ escape لوحده، ومفيش فلتر `safe` على كلام يوزر | 3 | ☐ |
| CSRF | token في كل form وكل POST | 5 | ☐ |
| HTTP security headers | HSTS · X-Frame-Options · nosniff · Referrer-Policy | 5 | ☐ |
| CSP | `script-src 'self'` من غير inline scripts | 5 | ☐ |
| API authentication & authorization | كل API محتاج login والدور الصح | 3 | ☐ |
| API rate limiting | 60 طلب في الدقيقة بالكتير | 5 | ☐ |

**Tests:** البحث بـ `' OR '1'='1` ميرجعش حاجة زيادة · عنوان فيه `<script>` بيظهر كنص · POST من غير CSRF token = 400 · الـ headers موجودة · API من غير login = 401 · أكتر من 60 طلب = 429.

**الـ Demo:** هجمة SQL injection و XSS في خانة البحث قدام الدكتور.

### محاضرة 9: Malware Prevention & Secure Resource Handling (عضو 2)

| المطلوب من الدكتور | إحنا بنعمله إزاي | Step | الحالة |
|---|---|---|---|
| Unauthorized code execution | مفيش `eval` ولا `pickle` على داتا يوزر | 5 | ☐ |
| Safe parsing of untrusted data | حجم الـ JSON محدود · PDF فيه `/JavaScript` مرفوض | 4، 5 | ☐ |
| Never execute uploaded files | الملفات بتنزل كـ attachment بس | 4 | ☐ |
| Allocation & release of resources | كل ملف واتصال بيتقفل | 1 | ✅ |
| Resource limits + DoS | 5 ميجا · rate limits · 50 نتيجة بحث بالكتير | 1، 5 | ◐ |
| Request size + execution timeouts | `MAX_CONTENT_LENGTH` + timeout لكل حاجة | 1، 5 | ◐ |
| Dependency verification | المكتبات متثبتة بالـ hash (`--require-hashes`) + pip-audit | 5 | ☐ |
| File/software integrity verification | SHA-256 لكل ملف، وبيتشيك قبل التحميل | 4 | ☐ |

**Tests:** PDF فيه `/JavaScript` مرفوض · ملف اتغيّر على الهارد ميتحمّلش · طلب 20 ميجا = 413 · تسطيب بـ hash غلط بيفشل.

**الـ Demo:** نعدّل ملف على الهارد، ونحاول نحمّله، والموقع يرفضه.

### الـ Functionality: الـ 13 حاجة الإجبارية (عضو 3 بيعرضهم)

| المطلوب | فين | Step | الحالة |
|---|---|---|---|
| Browser UI | الصفحات من التصميم | 1 | ✅ |
| Frontend + backend integration | Flask + APIs | 1، 3 | ◐ |
| Database | SQLite | 1 | ✅ |
| Registration & login | Sign up + Login | 2 | ☐ |
| User & admin dashboards | صفحة الطالب والدكتور والأدمن | 2، 3 | ☐ |
| RBAC | 3 أدوار | 2 | ☐ |
| CRUD | الدكتور: الامتحانات والأسئلة · الأدمن: اليوزرز | 3 | ☐ |
| Search | الامتحانات والطلاب | 3 | ☐ |
| Secure file upload & download | الـ PDFs | 4 | ☐ |
| Sensitive data protection | bcrypt + تشفير الأسئلة + HTTPS | 1، 5 | ◐ |
| Secure API endpoints | autosave · timer · search | 3 | ☐ |
| Security event logging | جدول `security_log` + صفحة الأدمن | 1، 3 | ◐ |
| Error & exception handling | صفحات الخطأ برقم مرجع | 1 | ✅ |

---

## أعمدة جدول الـ Testing (الدكتور طالبها بالظبط)

كل مسؤول يملا صفوف محاضراته، **3 tests على الأقل لكل محاضرة**:

| ID | Lecture | Mechanism | Description & input | Expected | Actual | Pass/Fail | Evidence | Corrective action |
|---|---|---|---|---|---|---|---|---|

- الـ **Evidence** مش screenshot بس، الدكتور كاتب إن الـ screenshots لوحدها مش كفاية: الـ test بيحفظ ناتجه في ملف، والملف ده هو الدليل.
- لو test فشل: نصلّح، ونعيد، ونكتب إيه اللي اتصلح في **Corrective action**.

## الحاجات اللي مش تبع محاضرة

| الحاجة | مين |
|---|---|
| تجميع التقرير التقني (19 جزء) وتقرير الـ Testing وتطليعهم PDF | نورسين + Claude |
| الـ Presentation: الشكل والـ slides العامة (الفكرة، والـ architecture، والخلاصة) | عضو 1 يبدأ الهيكل، وكل واحد يحط slides محاضراته |
| `06_Group_Contributions.pdf` (مين عمل إيه، بصدق) | نورسين |
| `README.txt` بالحسابات الوهمية، والـ ZIP | Claude، ونورسين تسلّم |

## المواعيد

| إمتى | إيه |
|---|---|
| **النهارده بالليل** | كل واحد خلّص الجزء النظري لمحاضراته · يبعت اسمه الكامل والـ ID |
| **بكرة 6 المغرب** | كل واحد خلّص جزءه في التقريرين + الـ slides بتاعته |
| **بكرة 10 بالليل** | اجتماع: كل واحد يشرح محاضراته في 3 دقايق ويعمل الـ demo، والباقي يسألوه من الأسئلة المتوقعة |
| **الخميس الصبح** | نورسين تسلّم الـ ZIP، وبعدين المناقشة |
