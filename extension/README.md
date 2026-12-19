# Mirotech SafeView – תוסף טשטוש תמונות וסרטונים

התוסף בודק כל תמונה וסרטון בדפדפן **במחשב עצמו** (מודל nsfwjs MobileNetV2, שום תמונה לא יוצאת מהמחשב), גם באתרי https.
כל תמונה מתחילה מטושטשת ונחשפת אחרי שנמצאה תקינה. תמונות לא הולמות נשארות מטושטשות, וסרטון לא הולם נעצר.

## בנייה
```
cd extension && npm i && node build.mjs
```
- `SafeView.zip` – Chrome Web Store (Chrome, Edge, Brave). פורסם: `gmojihdklkpmnfohjcelpchocdjcibdd` (מוגדר כברירת מחדל בקונסול).
- `SafeView-firefox.zip` – addons.mozilla.org (Manifest V2, המודל כקבצים ב-model/, מזהה `safeview@mirotech.solutions`).
- `SafeView-firefox-source.zip` – קוד המקור לבודקים של Mozilla (הם בונים אותו עם `npm ci && node build.mjs`).

## פרסום (פעם אחת)
1. חשבון מפתח: https://chrome.google.com/webstore/devconsole (5$ חד-פעמי).
2. New item → להעלות את SafeView.zip. נראות: **Unlisted** (לא מופיע בחיפוש, מותקן רק דרך המדיניות).
3. מדיניות פרטיות: "התוסף לא אוסף ולא שולח מידע. הסיווג נעשה במחשב בלבד."
4. אחרי האישור: להעתיק את מזהה התוסף (32 אותיות) לקונסול ← הגדרות ← "תוסף טשטוש תמונות".
5. בכרטיס הלקוח ← מדיניות ← "טשטוש תמונות וסרטונים": רגיל / מחמיר.

הסוכן מתקין את התוסף דרך ExtensionInstallForcelist ב-Chrome, Edge ו-Brave (Edge מתקין מהחנות של Chrome), מעביר לו את רמת הטשטוש,
וסוגר חלונות פרטיים (תוספים לא רצים בהם).

## Firefox
1. https://addons.mozilla.org/developers/ → Submit a New Add-on → **On this site** (הסוכן מתקין מהכתובת של AMO).
2. להעלות את `SafeView-firefox.zip`. כשנשאלים על קוד מקור: כן, להעלות את `SafeView-firefox-source.zip`
   (הערה לבודקים: "Build: npm ci && node build.mjs (Node 20+). Output: dist-firefox/. The model files in model/ are extracted from the nsfwjs npm package by build.mjs").
3. מדיניות פרטיות: אותו טקסט כמו ב-Chrome (PRIVACY.md).
4. אחרי האישור: קונסול ← הגדרות ← "מזהה התוסף ב-Firefox" = `safeview@mirotech.solutions`.

ב-Firefox הסוכן מתקין דרך ExtensionSettings (force_installed) ומאפשר את התוסף גם בחלונות פרטיים, כך שהגלישה הפרטית לא נסגרת.
