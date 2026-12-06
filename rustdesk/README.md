# MiroDesk – הגרסאות הממותגות של RustDesk (שלב 3)

המקור: https://github.com/rustdesk/rustdesk (רישיון **AGPL-3.0**).
עושים fork **ציבורי** בשם `mirotechsol/mirodesk-rustdesk`. ממנו נבנים שני קבצים:

| קובץ | למי | מה שונה |
|---|---|---|
| `MiroDesk.exe` | אתה והטכנאים (וגם להפצה כמוצר עצמאי) | ממשק מלא, לוגו וצבעי MiroDesk, רישום הקישור `mirodesk://` |
| `MiroDeskHost.exe` | נכנס לתוך קובץ ההתקנה של הסוכן | מצב קבלת חיבורים בלבד, בלי חלון חיבור יוצא, בלי שינוי הגדרות/סיסמה ע"י המשתמש |

## 1. שרת משלך (hbbs + hbbr)
VPS קטן עם IP קבוע (Hetzner / DigitalOcean, כ-5$ לחודש), פורטים פתוחים: TCP 21115–21117, UDP 21116 (21118–21119 רק ללקוח ווב).
```bash
docker run -d --name hbbs --net=host -v /opt/rustdesk:/root rustdesk/rustdesk-server hbbs
docker run -d --name hbbr --net=host -v /opt/rustdesk:/root rustdesk/rustdesk-server hbbr
cat /opt/rustdesk/id_ed25519.pub     # זה RD_KEY
```
DNS: `rd.mirotech.tech` → ה-IP של השרת. זה `RD_SERVER`.

## 2. השינויים ב-fork
1. **שרת ומפתח קבועים** – משתני סביבה בזמן הבנייה (נתמך ב-RustDesk): `RENDEZVOUS_SERVER=rd.mirotech.tech`, `RS_PUB_KEY=<המפתח>`.
   ראו https://rustdesk.com/docs/en/self-host/client-configuration/hardcode-settings/
2. **שם האפליקציה** – `APP_NAME` ב-`libs/hbb_common/src/config.rs` → `MiroDesk` (או `MiroDeskHost` בבנייה השנייה). השם קובע גם את סכמת הקישור `mirodesk://`.
3. **אייקונים ולוגו** – להחליף את `res/icon.ico`, `res/icon.png`, `res/32x32.png`, `res/128x128*.png`, `flutter/assets/icon.svg` בקבצים מ-`brand/` במאגר הזה (`mirodesk-icon.svg` הוא המקור; `mirodesk-icon-*.png` ו-`agent/assets/app.ico` נגזרים ממנו). אותו אייקון לשתי הגרסאות: MiroDesk ו-MiroDeskHost.
4. **צבעים** – `flutter/lib/common.dart` (MyTheme): accent `#1D6FE0`, navy `#13294B`, כתום `#F7801A` – כמו OmniPrint.
5. **Host בלבד** – בבנייה של MiroDeskHost: ברירת מחדל `verification-method=use-permanent-password`, הסתרת "שליטה במחשב מרוחק" ותפריט ההגדרות (אפשרויות `hide-*` ו-`conn-type=incoming` במערך ההגדרות הקשיחות), והתקנה כשירות (`--install-service`).
6. **About** – להשאיר את הקרדיט והרישיון של RustDesk, ולהוסיף קישור לקוד המקור של ה-fork (דרישת AGPL).

## 3. בנייה
ב-fork כבר יש workflow בשם `flutter-build.yml`. מוסיפים ב-Settings → Secrets: `RENDEZVOUS_SERVER`, `RS_PUB_KEY`, ומריצים את ה-workflow פעמיים (MiroDesk / MiroDeskHost) עם משתנה `APP_NAME`.
את הקישור ל-`MiroDeskHost.exe` מה-Release שמים במשתנה `HOST_RELEASE_URL` במאגר הראשי – ובניית קובץ ההתקנה תכניס אותו אוטומטית.

## 4. איך הפאנל מתחבר
- הסוכן מריץ `MiroDeskHost.exe --get-id` ומדווח את המזהה.
- הסוכן מגדיר סיסמה קבועה אקראית (`--password`), שולחת אותה מוצפנת לענן, ומחליף אותה 10 דקות אחרי כל חיבור.
- קליק ימני בפאנל ← "שליטה מרחוק" ← הדפדפן פותח `mirodesk://connection/new/<ID>?password=…` ← MiroDesk אצלך מתחבר דרך השרת שלך.
