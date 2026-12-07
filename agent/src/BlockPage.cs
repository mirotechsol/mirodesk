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
    /// the PC listens there) and this tiny web server answers on port 80 with a Hebrew page: the site, the support company,
    /// phone and a service-call button. Encrypted (https) addresses can't show our page without a certificate, so the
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

        static string Html(string host)
        {
            var wm = WatermarkConfig.Load() ?? new WatermarkConfig();
            var st = AgentState.Load();
            var company = string.IsNullOrEmpty(wm.company) ? "מרכז התמיכה" : wm.company;
            var phone = string.IsNullOrEmpty(wm.phone) ? st.SupportPhone : wm.phone;
            var call = string.IsNullOrEmpty(st.ReportUrl) ? "" : "<a class=\"b\" href=\"" + E(st.ReportUrl) + "\">פתיחת קריאת שירות</a>";
            var why = st.Lock == "full" || !string.IsNullOrEmpty(st.Isolated) ? "הגישה לאינטרנט במחשב הזה נעולה." : st.Lock == "allow" ? "במחשב הזה אפשר לגלוש רק לאתרים שאושרו." : "האתר הזה חסום לפי מדיניות הגלישה של המחשב.";
            return "<!DOCTYPE html><html lang=\"he\" dir=\"rtl\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>האתר חסום</title><style>"
                + "body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#F4F6FA;font-family:Heebo,'Segoe UI',Arial,sans-serif;color:#13294B}"
                + ".c{background:#fff;border:1px solid #E3E8F1;border-radius:16px;max-width:460px;width:90%;padding:36px 32px;text-align:center;box-shadow:0 10px 30px rgba(19,41,75,.08)}"
                + ".i{width:64px;height:64px;border-radius:16px;background:#13294B;color:#F2A900;font-size:34px;line-height:64px;margin:0 auto 18px}"
                + "h1{font-size:24px;margin:0 0 8px}.h{direction:ltr;font-weight:700;color:#1D6FE0;word-break:break-all;margin:0 0 14px}p{color:#5A6B85;margin:0 0 8px;line-height:1.6}"
                + ".s{margin-top:22px;padding-top:18px;border-top:1px solid #E3E8F1}.b{display:inline-block;margin-top:14px;background:#F2A900;color:#13294B;font-weight:700;text-decoration:none;padding:10px 22px;border-radius:10px}"
                + ".f{margin-top:20px;font-size:12px;color:#9AA7BB}.f b{color:#1D6FE0}.f i{color:#F7801A;font-style:normal;font-weight:700}"
                + "</style></head><body><div class=\"c\"><div class=\"i\">&#128274;</div><h1>האתר חסום</h1>"
                + (host != "" ? "<div class=\"h\">" + E(host) + "</div>" : "")
                + "<p>" + why + "</p><p>אם האתר נחוץ לעבודה, פנו לתמיכה ונבדוק.</p>"
                + "<div class=\"s\"><p><b>" + E(company) + "</b>" + (string.IsNullOrEmpty(phone) ? "" : " · <span dir=\"ltr\">" + E(phone) + "</span>") + "</p>" + call + "</div>"
                + "<div class=\"f\"><b>Miro</b><i>Desk</i></div></div></body></html>";
        }
    }
}
