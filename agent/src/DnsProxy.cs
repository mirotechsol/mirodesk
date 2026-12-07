using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace MiroDesk
{
    /// <summary>Filtering rules for the local DNS resolver. Replaced as a whole when the policy changes.</summary>
    public class DnsRules
    {
        public HashSet<string> Block = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> Allow = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> Mgmt = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public string Lock = "off";          // off | allow | full
        public bool SafeSearch;
        public bool Strict;
        public string Level = "off";
        public string YouTube = "off";       // off | moderate | strict | block (block is done in the browser, so allowed videos still play)         // filter level (why the upstream resolver blocked a name)
        public IPAddress[] Upstream = new IPAddress[0];   // filtering resolvers for the chosen level
        public IPAddress[] Local = new IPAddress[0];      // the network's own DNS (domain controller, router) for local names
        public string[] LocalSuffixes = new string[0];
    }

    /// <summary>
    /// The local DNS resolver (127.0.0.1:53 and [::1]:53) that every network adapter points to while a filter, a block
    /// list or an internet lock is active. Blocked names get 0.0.0.0 / :: ; everything else goes to the filtering
    /// resolver of the chosen level (Cloudflare for Families, CleanBrowsing), local names to the network's own DNS.
    /// </summary>
    public class DnsProxy : IDisposable
    {
        public volatile DnsRules Rules = new DnsRules();
        public readonly ConcurrentDictionary<string, int> Blocked = new ConcurrentDictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        public readonly ConcurrentDictionary<string, long> AllowedIps = new ConcurrentDictionary<string, long>();
        public Action<IEnumerable<string>> OnNewAllowedIps;      // allow-list lock: let these IPs through the firewall
        public string Error = "";
        readonly List<UdpClient> udp = new List<UdpClient>();
        readonly List<TcpListener> tcp = new List<TcpListener>();
        volatile bool running;

        // names browsers use to find encrypted DNS; blocking them keeps them on our resolver
        static readonly string[] DohHosts = {
            "use-application-dns.net", "dns.google", "dns.google.com", "cloudflare-dns.com", "mozilla.cloudflare-dns.com", "chrome.cloudflare-dns.com",
            "one.one.one.one", "1dot1dot1dot1.cloudflare-dns.com", "doh.opendns.com", "dns.quad9.net", "dns.nextdns.io", "doh.cleanbrowsing.org",
            "dns.adguard.com", "dns.adguard-dns.com", "doh.mullvad.net", "dns.mullvad.net", "doh.dns.sb", "dns.brave.com" };
        static readonly HashSet<string> DohSet = new HashSet<string>(DohHosts, StringComparer.OrdinalIgnoreCase);
        // Windows checks these to show "connected"; always resolvable
        static readonly string[] Ncsi = { "msftconnecttest.com", "msftncsi.com" };
        static readonly Regex GoogleHost = new Regex(@"^(www\.)?google\.[a-z]{2,3}(\.[a-z]{2})?$", RegexOptions.IgnoreCase);

        public bool Start()
        {
            running = true;
            BlockPage.Start();
            foreach (var ip in new[] { IPAddress.Loopback, IPAddress.IPv6Loopback })
            {
                try
                {
                    var u = new UdpClient(ip.AddressFamily);
                    u.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, false);
                    try { u.Client.IOControl(-1744830452 /* SIO_UDP_CONNRESET */, new byte[] { 0 }, null); } catch { }
                    u.Client.Bind(new IPEndPoint(ip, 53));
                    udp.Add(u);
                    new Thread(() => UdpLoop(u)) { IsBackground = true, Name = "dns-udp" }.Start();
                    var t = new TcpListener(ip, 53);
                    t.Start();
                    tcp.Add(t);
                    new Thread(() => TcpLoop(t)) { IsBackground = true, Name = "dns-tcp" }.Start();
                }
                catch (Exception e)
                {
                    if (ip.Equals(IPAddress.Loopback)) { Error = "פורט DNS 53 תפוס במחשב (" + e.Message + ")"; Util.Log("dns: " + Error); Dispose(); return false; }
                }
            }
            Util.Log("dns: local resolver listening");
            return true;
        }

        public bool Running { get { return running && udp.Count > 0; } }

        void UdpLoop(UdpClient u)
        {
            while (running)
            {
                try
                {
                    var from = new IPEndPoint(u.Client.AddressFamily == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any, 0);
                    var q = u.Receive(ref from);
                    var client = from;
                    ThreadPool.QueueUserWorkItem(_ =>
                    {
                        try { var r = Answer(q, false); if (r != null) u.Send(r, r.Length, client); }
                        catch (Exception e) { Util.Log("dns udp: " + e.Message); }
                    });
                }
                catch (SocketException) { if (!running) return; }
                catch (ObjectDisposedException) { return; }
                catch (Exception e) { Util.Log("dns loop: " + e.Message); Thread.Sleep(200); }
            }
        }

        void TcpLoop(TcpListener t)
        {
            while (running)
            {
                try
                {
                    var c = t.AcceptTcpClient();
                    ThreadPool.QueueUserWorkItem(_ =>
                    {
                        try
                        {
                            using (c)
                            using (var s = c.GetStream())
                            {
                                s.ReadTimeout = 5000;
                                var q = ReadFramed(s);
                                if (q == null) return;
                                var r = Answer(q, true);
                                if (r == null) return;
                                s.Write(new[] { (byte)(r.Length >> 8), (byte)r.Length }, 0, 2);
                                s.Write(r, 0, r.Length);
                            }
                        }
                        catch { }
                    });
                }
                catch (SocketException) { if (!running) return; }
                catch (ObjectDisposedException) { return; }
            }
        }

        static byte[] ReadFramed(System.IO.Stream s)
        {
            var lb = ReadN(s, 2);
            if (lb == null) return null;
            return ReadN(s, (lb[0] << 8) | lb[1]);
        }
        static byte[] ReadN(System.IO.Stream s, int n)
        {
            var b = new byte[n]; int o = 0;
            while (o < n) { var k = s.Read(b, o, n - o); if (k <= 0) return null; o += k; }
            return b;
        }

        // ---------- the decision ----------
        public enum Verdict { Forward, Local, Block, SafeRewrite }

        public byte[] Answer(byte[] q, bool overTcp)
        {
            string name; int qtype, qend;
            if (!ParseQuestion(q, out name, out qtype, out qend)) return null;
            var R = Rules;
            string safe;
            var v = Decide(R, name, out safe);
            switch (v)
            {
                case Verdict.Block:
                    Blocked.AddOrUpdate(name, 1, (k, n) => n + 1);
                    BlockPage.Note(name, R.Lock == "full" ? "lock" : R.Lock == "allow" && !Match(R.Allow, name.TrimEnd('.').ToLowerInvariant()) ? "allow" : "policy");
                    return BlockResponse(q, qtype, qend);
                case Verdict.Local:
                    return Forward(q, R.Local.Length > 0 ? R.Local : R.Upstream, overTcp) ?? Servfail(q, qend);
                case Verdict.SafeRewrite:
                    return SafeAnswer(q, qtype, qend, safe, R) ?? Servfail(q, qend);
                default:
                    var r = Forward(q, R.Upstream, overTcp) ?? Servfail(q, qend);
                    // the filtering resolver blocks with 0.0.0.0 / :: → show our page with the right wording
                    if (R.Level != "off" && UpstreamBlocked(r))
                    {
                        Blocked.AddOrUpdate(name, 1, (k, n) => n + 1);
                        BlockPage.Note(name, R.Level == "security" ? "danger" : "adult");
                        return BlockResponse(q, qtype, qend);
                    }
                    if (R.Lock == "allow" && OnNewAllowedIps != null) CollectIps(r);
                    return r;
            }
        }

        public static Verdict Decide(DnsRules R, string name, out string safeHost)
        {
            safeHost = null;
            name = name.TrimEnd('.').ToLowerInvariant();
            if (Match(R.Mgmt, name) || Ncsi.Any(n => name == n || name.EndsWith("." + n))) return Verdict.Forward;
            if (IsLocal(R, name)) return Verdict.Local;
            if (R.Lock == "full") return Verdict.Block;
            var allowed = Match(R.Allow, name);
            if (R.Lock == "allow" && !allowed) return Verdict.Block;
            if (!allowed && (Match(R.Block, name) || Match(DohSet, name))) return Verdict.Block;
            if (R.YouTube == "moderate" || R.YouTube == "strict")
            {
                if (name == "www.youtube.com" || name == "m.youtube.com" || name == "youtube.com" || name == "youtubei.googleapis.com" || name == "youtube.googleapis.com" || name == "www.youtube-nocookie.com")
                { safeHost = R.YouTube == "strict" ? "restrict.youtube.com" : "restrictmoderate.youtube.com"; return Verdict.SafeRewrite; }
            }
            if (R.SafeSearch)
            {
                if (GoogleHost.IsMatch(name)) { safeHost = "forcesafesearch.google.com"; return Verdict.SafeRewrite; }
                if (name == "www.youtube.com" || name == "m.youtube.com" || name == "youtube.com" || name == "youtubei.googleapis.com" || name == "youtube.googleapis.com" || name == "www.youtube-nocookie.com")
                { safeHost = R.Strict ? "restrict.youtube.com" : "restrictmoderate.youtube.com"; return Verdict.SafeRewrite; }
                if (name == "www.bing.com" || name == "bing.com") { safeHost = "strict.bing.com"; return Verdict.SafeRewrite; }
                if (name == "duckduckgo.com" || name == "www.duckduckgo.com") { safeHost = "safe.duckduckgo.com"; return Verdict.SafeRewrite; }
            }
            return Verdict.Forward;
        }

        /// <summary>"example.com" in a list matches example.com and every sub-domain.</summary>
        public static bool Match(HashSet<string> set, string name)
        {
            if (set == null || set.Count == 0) return false;
            var n = name;
            while (true)
            {
                if (set.Contains(n)) return true;
                var i = n.IndexOf('.');
                if (i < 0) return false;
                n = n.Substring(i + 1);
            }
        }

        static bool IsLocal(DnsRules R, string name)
        {
            if (name.IndexOf('.') < 0) return true;
            if (name.EndsWith(".local") || name.EndsWith(".lan") || name.EndsWith(".home.arpa") || name.EndsWith(".internal") || name.EndsWith(".in-addr.arpa") || name.EndsWith(".ip6.arpa")) return true;
            foreach (var s in R.LocalSuffixes) if (s.Length > 0 && (name == s || name.EndsWith("." + s))) return true;
            return false;
        }

        // ---------- DNS wire format ----------
        public static bool ParseQuestion(byte[] q, out string name, out int qtype, out int end)
        {
            name = ""; qtype = 0; end = 0;
            if (q == null || q.Length < 17) return false;
            if (((q[4] << 8) | q[5]) < 1) return false;
            var sb = new StringBuilder();
            int p = 12;
            while (p < q.Length)
            {
                int len = q[p];
                if (len == 0) { p++; break; }
                if ((len & 0xC0) != 0 || p + 1 + len > q.Length) return false;
                if (sb.Length > 0) sb.Append('.');
                sb.Append(Encoding.ASCII.GetString(q, p + 1, len));
                p += 1 + len;
            }
            if (p + 4 > q.Length) return false;
            qtype = (q[p] << 8) | q[p + 1];
            end = p + 4;
            name = sb.ToString().ToLowerInvariant();
            return name.Length > 0;
        }

        static byte[] Header(byte[] q, int rcode, int ancount)
        {
            var h = new byte[12];
            h[0] = q[0]; h[1] = q[1];
            h[2] = (byte)(0x80 | (q[2] & 0x79));      // QR, keep opcode + RD
            h[3] = (byte)(0x80 | rcode);               // RA
            h[5] = 1;                                  // one question
            h[7] = (byte)ancount;
            return h;
        }

        static byte[] Build(byte[] q, int qend, int rcode, List<byte[]> answers)
        {
            var o = new List<byte>(Header(q, rcode, answers.Count));
            for (int i = 12; i < qend; i++) o.Add(q[i]);
            foreach (var a in answers) o.AddRange(a);
            return o.ToArray();
        }

        static byte[] Rr(int type, int ttl, byte[] data)
        {
            var r = new List<byte> { 0xC0, 0x0C, (byte)(type >> 8), (byte)type, 0, 1, (byte)(ttl >> 24), (byte)(ttl >> 16), (byte)(ttl >> 8), (byte)ttl, (byte)(data.Length >> 8), (byte)data.Length };
            r.AddRange(data);
            return r.ToArray();
        }

        static byte[] BlockResponse(byte[] q, int qtype, int qend)
        {
            // with the branded page running: IPv4 → our page, no IPv6 answer (so the browser goes to the page)
            if (qtype == 1) return Build(q, qend, 0, new List<byte[]> { Rr(1, 10, BlockPage.Running ? BlockPage.Ip.GetAddressBytes() : new byte[4]) });
            if (qtype == 28) return Build(q, qend, 0, BlockPage.Running ? new List<byte[]>() : new List<byte[]> { Rr(28, 60, new byte[16]) });
            return Build(q, qend, 0, new List<byte[]>());     // no data
        }

        static byte[] Servfail(byte[] q, int qend) { return Build(q, qend, 2, new List<byte[]>()); }

        static byte[] Forward(byte[] q, IPAddress[] servers, bool overTcp)
        {
            foreach (var s in servers)
            {
                try
                {
                    if (!overTcp)
                    {
                        using (var c = new UdpClient(s.AddressFamily))
                        {
                            c.Client.ReceiveTimeout = 2500;
                            c.Connect(s, 53);
                            c.Send(q, q.Length);
                            var ep = new IPEndPoint(IPAddress.Any, 0);
                            var r = c.Receive(ref ep);
                            if (r.Length >= 12 && r[0] == q[0] && r[1] == q[1]) return r;
                        }
                    }
                    else
                    {
                        using (var c = new TcpClient(s.AddressFamily))
                        {
                            c.ReceiveTimeout = 4000; c.SendTimeout = 4000;
                            if (!c.ConnectAsync(s, 53).Wait(3000)) continue;
                            var st = c.GetStream();
                            st.Write(new[] { (byte)(q.Length >> 8), (byte)q.Length }, 0, 2);
                            st.Write(q, 0, q.Length);
                            var r = ReadFramed(st);
                            if (r != null) return r;
                        }
                    }
                }
                catch { }
            }
            return null;
        }

        /// <summary>SafeSearch: answer www.google.com with the addresses of forcesafesearch.google.com (and so on).</summary>
        static byte[] SafeAnswer(byte[] q, int qtype, int qend, string safeHost, DnsRules R)
        {
            if (qtype != 1 && qtype != 28) return Build(q, qend, 0, new List<byte[]>());
            var sq = new List<byte> { 0x4D, 0x44, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 };
            foreach (var l in safeHost.Split('.')) { sq.Add((byte)l.Length); sq.AddRange(Encoding.ASCII.GetBytes(l)); }
            sq.AddRange(new byte[] { 0, (byte)(qtype >> 8), (byte)qtype, 0, 1 });
            var r = Forward(sq.ToArray(), R.Upstream, false);
            if (r == null) return null;
            var answers = new List<byte[]>();
            foreach (var a in Records(r)) if (a.Item1 == qtype) answers.Add(Rr(qtype, 300, a.Item2));
            return Build(q, qend, 0, answers);
        }

        /// <summary>(type, rdata) of every answer record in a response.</summary>
        public static List<Tuple<int, byte[]>> Records(byte[] r)
        {
            var list = new List<Tuple<int, byte[]>>();
            try
            {
                int qd = (r[4] << 8) | r[5], an = (r[6] << 8) | r[7];
                int p = 12;
                for (int i = 0; i < qd; i++) { p = SkipName(r, p) + 4; }
                for (int i = 0; i < an && p < r.Length; i++)
                {
                    p = SkipName(r, p);
                    int type = (r[p] << 8) | r[p + 1];
                    int len = (r[p + 8] << 8) | r[p + 9];
                    p += 10;
                    var d = new byte[len];
                    Buffer.BlockCopy(r, p, d, 0, len);
                    list.Add(Tuple.Create(type, d));
                    p += len;
                }
            }
            catch { }
            return list;
        }

        static int SkipName(byte[] r, int p)
        {
            while (true)
            {
                int l = r[p];
                if (l == 0) return p + 1;
                if ((l & 0xC0) == 0xC0) return p + 2;
                p += 1 + l;
            }
        }

        static bool UpstreamBlocked(byte[] r)
        {
            try
            {
                var recs = Records(r).Where(a => a.Item1 == 1 || a.Item1 == 28).ToList();
                return recs.Count > 0 && recs.All(a => a.Item2.All(b => b == 0));
            }
            catch { return false; }
        }

        void CollectIps(byte[] r)
        {
            var fresh = new List<string>();
            foreach (var a in Records(r))
            {
                if (a.Item1 != 1 && a.Item1 != 28) continue;
                var ip = new IPAddress(a.Item2).ToString();
                if (AllowedIps.TryAdd(ip, Util.Now())) fresh.Add(ip);
            }
            if (fresh.Count > 0) { try { OnNewAllowedIps(fresh); } catch (Exception e) { Util.Log("allow ips: " + e.Message); } }
        }

        public Dictionary<string, int> TakeBlocked()
        {
            var d = new Dictionary<string, int>();
            foreach (var k in Blocked.Keys.ToArray()) { int n; if (Blocked.TryRemove(k, out n)) d[k] = n; }
            return d.OrderByDescending(x => x.Value).Take(60).ToDictionary(x => x.Key, x => x.Value);
        }

        public void Dispose()
        {
            running = false;
            BlockPage.Stop();
            foreach (var u in udp) { try { u.Close(); } catch { } }
            foreach (var t in tcp) { try { t.Stop(); } catch { } }
            udp.Clear(); tcp.Clear();
        }
    }
}
