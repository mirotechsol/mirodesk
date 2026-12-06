# MiroDesk (by Mirotech Solutions) – מדריך הקמה

ניהול מחשבי לקוחות מהענן: מלאי חומרה ותוכנה, ניטור והתראות, סימן מים על שולחן העבודה, ושליטה מרחוק בקליק ימני (RustDesk ממותג).
אותה תשתית ואותו עיצוב כמו OmniPrint: Cloudflare Worker + D1, פאנל בעברית, סוכן Windows ב-C#, קובץ התקנה Inno Setup שנבנה ב-GitHub Actions.

## מבנה התיקיות
| תיקייה | מה יש בה |
|---|---|
| `worker/src/server.js` | השרת: API, פאנל, נקודות הקצה של הסוכן |
| `worker/src/client/` | הפאנל (JS נקי, אותו `app.css` של OmniPrint) |
| `worker/schema.sql` | מבנה מסד הנתונים (D1 בשם `mirodesk-db`) |
| `worker/test/` | בדיקות (`node build.mjs && node test/run.mjs`) ותצוגה מקומית (`node test/dev-server.mjs`) |
| `agent/` | הסוכן ל-Windows (C#, .NET Framework 4.8, בלי חבילות חיצוניות) |
| `installer/setup.iss` | קובץ ההתקנה |
| `rustdesk/` | ההוראות ל-fork הממותג של RustDesk (שלב 3) |
| `brand/` | אייקון MiroDesk |

## שלב 1 – השרת ב-Cloudflare (כ-10 דקות)
1. **D1 → Create database** בשם `mirodesk-db` → **Console** → מדביקים את כל `worker/schema.sql` → Execute.
2. **Workers & Pages → Create Worker** בשם `mirodesk` → Deploy.
3. מקומית: `cd worker && node build.mjs` → **Edit code** → מדביקים את כל `worker/dist/worker.js` → Deploy.
4. **Settings → Bindings → D1**: שם משתנה `DB`, מסד `mirodesk-db`.
5. **Settings → Variables and Secrets**: `SETUP_KEY` (סוד), ובהמשך `RD_SERVER` ו-`RD_KEY` (שלב 3).
6. **Triggers → Cron**: `*/15 * * * *` (התראת "מחשב לא מדווח" וניקוי).
7. נכנסים ל-`https://mirodesk.<החשבון>.workers.dev/setup` → יוצרים מנהל → מפעילים אימות דו-שלבי בהגדרות.

> מומלץ Workers Paid (5$): כל מחשב מדווח כל 5 דקות (כ-8,600 בקשות בחודש למחשב).

## שלב 2 – קובץ ההתקנה
1. משתנה מאגר `SERVER_URL` = כתובת ה-Worker.
2. **Actions → build-agent → Run workflow** → `MiroDesk_Setup.exe` ב-Artifacts. Tag `v1.0.0` → Release.
3. בפאנל → הגדרות → "קישור לקובץ ההתקנה": `https://github.com/<user>/<repo>/releases/latest/download/MiroDesk_Setup.exe` (או R2 בשם `FILES` עם `MiroDesk_Setup.exe`).

## שלב 3 – שליטה מרחוק
ראו `rustdesk/README.md`: שרת hbbs/hbbr, fork ממותג, שתי בנייות (MiroDesk ו-MiroDeskHost).
עד אז אפשר לבדוק עם RustDesk רגיל מותקן במחשב הלקוח – הסוכן מזהה אותו, מחבר אותו לשרת שלך ומדווח מזהה וסיסמה.

## איך זה עובד
- **סוכן**: שירות Windows (SYSTEM) + אייקון מגש בכל משתמש. דיווח מצב כל 5 דקות, מלאי מלא כל 6 שעות או לפי בקשה מהפאנל.
- **סימן מים**: חלון שקוף בשכבת שולחן העבודה (מאחורי האייקונים, מעל הרקע) בכל המסכים: לוגו, שם החברה, שם המחשב, טלפון תמיכה, שורה לכל לקוח ומזהה התמיכה. נשלט מהפאנל לכל לקוח.
- **התראות**: דיסק מתמלא, דיסק כושל (SMART), אנטי-וירוס כבוי, זיכרון מלא, מחשב שלא מדווח.
- **אבטחה**: טוקן נפרד לכל מחשב (נשמר רק ל-SYSTEM), סיסמת השליטה נשמרת מוצפנת ומתחלפת 10 דקות אחרי כל חיבור, כל חיבור מרחוק נרשם ביומן הפעולות.
