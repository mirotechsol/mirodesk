using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace MiroDesk
{
    /// <summary>
    /// Branded "site blocked" page. Blocked names resolve to 127.77.77.77 (a private loopback address, so nothing else on
    /// the PC listens there) and this tiny web server answers on port 80 with a Hebrew notice and the MiroTech logo
    /// (no phone number, by the owner's request); the wording depends on why the name was blocked. Encrypted (https) addresses can't show our page without a certificate, so the
    /// browser shows its own "can't connect" error there; Chrome and Edge fall back to http for typed addresses and show it.
    /// </summary>
    public static class BlockPage
    {
        public static readonly IPAddress Ip = IPAddress.Parse("127.77.77.77");
        static TcpListener listener;
        public static bool Running { get { return listener != null; } }

        public static void Start()
        {
            if (listener != null) return;
            try
            {
                var l = new TcpListener(Ip, 80);
                l.Start();
                listener = l;
                new Thread(() => Loop(l)) { IsBackground = true, Name = "blockpage" }.Start();
            }
            catch (Exception e) { listener = null; Util.Log("block page: " + e.Message); }
        }

        public static void Stop() { var l = listener; listener = null; if (l != null) try { l.Stop(); } catch { } }

        static void Loop(TcpListener l)
        {
            while (listener == l)
            {
                TcpClient c;
                try { c = l.AcceptTcpClient(); } catch { break; }
                ThreadPool.QueueUserWorkItem(_ => Serve(c));
            }
        }

        static void Serve(TcpClient c)
        {
            using (c)
            {
                try
                {
                    c.ReceiveTimeout = 3000; c.SendTimeout = 3000;
                    var s = c.GetStream();
                    var buf = new byte[4096]; var n = 0;
                    while (n < buf.Length) { var r = s.Read(buf, n, buf.Length - n); if (r <= 0) break; n += r; if (Encoding.ASCII.GetString(buf, 0, n).Contains("\r\n\r\n")) break; }
                    var req = Encoding.ASCII.GetString(buf, 0, n);
                    var host = "";
                    foreach (var line in req.Split('\n'))
                        if (line.StartsWith("Host:", StringComparison.OrdinalIgnoreCase)) { host = line.Substring(5).Trim(); break; }
                    var colon = host.IndexOf(':'); if (colon > 0) host = host.Substring(0, colon);
                    var isPage = req.StartsWith("GET / ") || req.StartsWith("GET /?") || req.StartsWith("GET /index");
                    var body = Encoding.UTF8.GetBytes(isPage || req.StartsWith("GET ") ? Html(host) : "");
                    var head = "HTTP/1.1 " + (isPage ? "200 OK" : "403 Forbidden") + "\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: " + body.Length + "\r\n\r\n";
                    var h = Encoding.ASCII.GetBytes(head);
                    s.Write(h, 0, h.Length); s.Write(body, 0, body.Length);
                }
                catch { }
            }
        }

        static string E(string s) { return WebUtility.HtmlEncode(s ?? ""); }

        const string Logo = @"<svg xmlns=""http://www.w3.org/2000/svg"" viewBox=""0 0 120 120"" width=""76"" height=""76""><rect width=""120"" height=""120"" rx=""28"" fill=""#11243E""/><g stroke-opacity="".22"" stroke=""#fff"" stroke-width=""2.5""><line x1=""33"" y1=""33"" x2=""87"" y2=""33""/><line x1=""25"" y1=""89"" x2=""95"" y2=""89""/></g><g fill=""none"" stroke-width=""8"" stroke-linecap=""round"" stroke-linejoin=""round""><polyline points=""25,89 33,33 60,64"" stroke=""#2596FF""/><polyline points=""60,64 87,33 95,89"" stroke=""#FF8319""/></g><g stroke=""#11243E"" stroke-width=""3.5""><circle cx=""25"" cy=""89"" r=""9"" fill=""#2596FF""/><circle cx=""33"" cy=""33"" r=""9"" fill=""#2596FF""/><circle cx=""87"" cy=""33"" r=""9"" fill=""#FF8319""/><circle cx=""95"" cy=""89"" r=""9"" fill=""#FF8319""/><circle cx=""60"" cy=""64"" r=""10.5"" fill=""#fff""/></g></svg>";

        // why each name was blocked (filled by the resolver): policy | allow | lock | adult | danger
        static readonly System.Collections.Concurrent.ConcurrentDictionary<string, string> reasons = new System.Collections.Concurrent.ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public static void Note(string host, string reason)
        {
            host = (host ?? "").TrimEnd('.');
            if (host == "") return;
            if (reasons.Count > 5000) reasons.Clear();
            reasons[host] = reason;
        }

        static string Html(string host)
        {
            string reason; if (!reasons.TryGetValue(host ?? "", out reason)) reason = "policy";
            var st = AgentState.Load();
            if (!string.IsNullOrEmpty(st.Isolated)) reason = "lock";
            string icon, title, sub, text; var canAsk = true;
            switch (reason)
            {
                case "adult":
                    icon = "&#9940;"; title = "תוכן בלתי הולם – הגישה אינה מורשית";
                    sub = "האתר מכיל תוכן שאינו תואם את ערכי הארגון\\המוסד.";
                    text = "הגישה לאתר חסומה לצמיתות ואינה ניתנת לפתיחה. ניסיון הגלישה נרשם במערכת.";
                    canAsk = false; break;
                case "danger":
                    icon = "&#9888;&#65039;"; title = "עצרנו אתר מסוכן";
                    sub = "האתר זוהה כמתחזה או כמפיץ תוכנות זדוניות.";
                    text = "מירוטק פתרונות שומרים על המחשב ועל הפרטים שלך. אם בכל זאת נראה לך שזו טעות, שלחו לנו את הכתובת ונבדוק.";
                    break;
                case "lock":
                    icon = "&#128274;"; title = "הגישה לאינטרנט נעולה כרגע";
                    sub = "במחשב זה הגלישה הופסקה במדיניות הארגון\\המוסד.";
                    text = "צריכים לגלוש לאתר מסוים? שלחו לנו את הכתובת ונבדוק.";
                    break;
                default:
                    icon = "&#128737;&#65039;"; title = "מירוטק פתרונות שומרים ומגנים עליך";
                    sub = reason == "allow" ? "במחשב זה אפשר לגלוש רק לאתרים שאושרו מראש." : "האתר הזה נחסם במדיניות הארגון\\המוסד אליו אתה משתייך.";
                    text = "בטוחים שהמקום שניסיתם לגלוש אליו בטוח? שלחו לנו את הכתובת ונבדוק.";
                    break;
            }
            var ask = canAsk && !string.IsNullOrEmpty(st.ReportUrl)
                ? "<a class=\"b\" href=\"" + E(st.ReportUrl + "&site=" + Uri.EscapeDataString(host ?? "")) + "\">לחצו כאן לבדיקה ופתיחה</a>" : "";
            return "<!DOCTYPE html><html lang=\"he\" dir=\"rtl\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>" + (reason == "adult" ? "הגישה אינה מורשית" : "האתר נחסם") + "</title><style>"
                + "body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#F4F6FA;font-family:Heebo,'Segoe UI',Arial,sans-serif;color:#13294B}"
                + ".c{background:#fff;border:1px solid #E3E8F1;border-radius:18px;max-width:500px;width:90%;padding:34px 32px 26px;text-align:center;box-shadow:0 12px 34px rgba(19,41,75,.09)}"
                + (reason == "adult" ? ".c{border-top:5px solid #DC2626}" : reason == "danger" ? ".c{border-top:5px solid #F2A900}" : ".c{border-top:5px solid #1D6FE0}")
                + "svg{display:block;margin:0 auto 16px}.e{font-size:30px;margin-bottom:6px}h1{font-size:23px;line-height:1.4;margin:0 0 8px}.u{font-weight:600;margin:0 0 8px}"
                + ".h{direction:ltr;display:inline-block;background:#F6F8FB;border:1px solid #E3E8F1;border-radius:8px;padding:4px 12px;font-weight:700;color:#1D6FE0;word-break:break-all;margin:6px 0 14px}"
                + "p{color:#5A6B85;margin:0 0 8px;line-height:1.65}.b{display:inline-block;margin-top:10px;background:#F7801A;color:#fff;font-weight:700;text-decoration:none;padding:11px 24px;border-radius:11px}.b:hover{background:#E36F0C}"
                + ".f{margin-top:24px;padding-top:14px;border-top:1px solid #E3E8F1;display:flex;align-items:center;justify-content:center;gap:8px;font-family:Poppins,'Segoe UI',Arial,sans-serif;font-weight:700;font-size:16px;letter-spacing:-.01em}.f .a{color:#13294B}.f .o{color:#F7801A}.f small{font-weight:400;font-size:11px;color:#9AA7BB;letter-spacing:.12em;margin-right:4px}"
                + "</style></head><body><div class=\"c\">" + Logo
                + "<div class=\"e\">" + icon + "</div><h1>" + title + "</h1><p class=\"u\">" + sub + "</p>"
                + (host != "" ? "<div class=\"h\">" + E(host) + "</div>" : "")
                + "<p>" + text + "</p>" + ask
                + "<div class=\"f\" dir=\"ltr\"><span><span class=\"a\">Miro</span><span class=\"o\">tech</span></span><small>SOLUTIONS</small></div></div></body></html>";
        }
    }
}
