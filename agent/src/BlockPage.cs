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
    /// (no phone number, by the owner's request). Encrypted (https) addresses can't show our page without a certificate, so the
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

        const string Logo = @"<svg xmlns=""http://www.w3.org/2000/svg"" viewBox=""0 0 512 512"" width=""72"" height=""72""><rect width=""512"" height=""512"" rx=""112"" fill=""#11243E""/><defs><linearGradient id=""brandGrad"" x1=""0%"" y1=""0%"" x2=""100%"" y2=""0%""><stop offset=""0%"" stop-color=""#2596FF""/><stop offset=""50%"" stop-color=""#5889C8""/><stop offset=""100%"" stop-color=""#FF8319""/></linearGradient><linearGradient id=""chinGrad"" gradientUnits=""userSpaceOnUse"" x1=""64"" y1=""0"" x2=""448"" y2=""0""><stop offset=""0%"" stop-color=""#2596FF""/><stop offset=""50%"" stop-color=""#5889C8""/><stop offset=""100%"" stop-color=""#FF8319""/></linearGradient></defs><rect x=""64"" y=""88"" width=""384"" height=""256"" rx=""24"" ry=""24"" fill=""none"" stroke=""url(#brandGrad)"" stroke-width=""18"" stroke-linejoin=""round""/><line x1=""64"" y1=""296"" x2=""448"" y2=""296"" stroke=""url(#chinGrad)"" stroke-width=""16""/><path d=""M 212 344 C 212 380, 196 404, 168 416 L 344 416 C 316 404, 300 380, 300 344"" fill=""none"" stroke=""url(#brandGrad)"" stroke-width=""18"" stroke-linecap=""round"" stroke-linejoin=""round""/><g transform=""translate(226, 192)"" fill=""none"" stroke=""#FFFFFF"" stroke-width=""11"" stroke-linecap=""round"" stroke-linejoin=""round""><circle cx=""0"" cy=""0"" r=""20""/><path d=""M -8 -48 L 8 -48 L 11 -36 A 38 38 0 0 1 22 -31 L 33 -37 L 44 -26 L 37 -15 A 38 38 0 0 1 42 -4 L 54 -1 L 54 15 L 42 18 A 38 38 0 0 1 37 29 L 44 40 L 33 51 L 22 44 A 38 38 0 0 1 11 49 L 8 61 L -8 61 L -11 49 A 38 38 0 0 1 -22 44 L -33 51 L -44 40 L -37 29 A 38 38 0 0 1 -42 18 L -54 15 L -54 -1 L -42 -4 A 38 38 0 0 1 -37 -15 L -44 -26 L -33 -37 L -22 -31 A 38 38 0 0 1 -11 -36 Z"" transform=""translate(0, -6.5) scale(0.88)""/></g><g transform=""translate(278, 192) rotate(45)"" fill=""none"" stroke=""#FFFFFF"" stroke-width=""11"" stroke-linecap=""round"" stroke-linejoin=""round""><rect x=""-12"" y=""6"" width=""24"" height=""48"" rx=""10"" fill=""#11243E"" stroke=""#FFFFFF"" stroke-width=""11""/><line x1=""0"" y1=""6"" x2=""0"" y2=""-42""/><polygon points=""-5,-42 5,-42 3,-54 -3,-54"" fill=""#FFFFFF"" stroke=""#FFFFFF"" stroke-width=""4""/></g></svg>";

        /// <summary>Wording requested by the owner: no phone number, only the organization notice and the MiroTech logo.</summary>
        static string Html(string host)
        {
            return "<!DOCTYPE html><html lang=\"he\" dir=\"rtl\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>האתר נחסם</title><style>"
                + "body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#F4F6FA;font-family:Heebo,'Segoe UI',Arial,sans-serif;color:#13294B}"
                + ".c{background:#fff;border:1px solid #E3E8F1;border-radius:16px;max-width:480px;width:90%;padding:36px 32px 28px;text-align:center;box-shadow:0 10px 30px rgba(19,41,75,.08)}"
                + "svg{display:block;margin:0 auto 18px}h1{font-size:22px;line-height:1.5;margin:0 0 10px}.h{direction:ltr;font-weight:700;color:#1D6FE0;word-break:break-all;margin:0 0 6px}"
                + ".f{margin-top:24px;padding-top:16px;border-top:1px solid #E3E8F1;font-family:Poppins,'Segoe UI',Arial,sans-serif;font-weight:700;font-size:15px;letter-spacing:-.01em}.f .a{color:#1D6FE0}.f .b{color:#F7801A}.f small{display:block;font-weight:400;font-size:11px;color:#9AA7BB;margin-top:2px}"
                + "</style></head><body><div class=\"c\">" + Logo
                + "<h1>דף זה נחסם במדיניות הארגון\\המוסד אליו אתה משתייך.<br>אנא פנה למנהל.</h1>"
                + (host != "" ? "<div class=\"h\">" + E(host) + "</div>" : "")
                + "<div class=\"f\" dir=\"ltr\"><span class=\"a\">Miro</span><span class=\"b\">Tech</span><small>Mirotech Solutions</small></div></div></body></html>";
        }
    }
}
