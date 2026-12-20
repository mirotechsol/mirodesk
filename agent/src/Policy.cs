using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;

namespace MiroDesk
{
    /// <summary>The policy sent by the console with every report (content filter, internet lock, uninstall protection).</summary>
    public class PolicyConfig
    {
        public string filter = "off";        // off | security | family | strict
        public bool safesearch;
        public string[] block = new string[0];
        public string[] allow = new string[0];
        public string @lock = "off";         // off | allow | full
        public bool protect;
        public bool allow_uninstall = true;
        public string secret = "";
        public string[] mgmt = new string[0];
        public bool ransom = true;           // anti-ransomware (decoy files + isolation)
        public string img = "off";           // browser image/video blurring (SafeView extension): off | normal | strict
        public string ext_id = "";           // SafeView id in the Chrome Web Store (Chrome, Edge and Brave install it from there)
        public string ext_ff = "";           // SafeView id on addons.mozilla.org (Firefox installs it from there); empty = not published yet
        public string youtube = "off";       // off | moderate | strict | block
        public string[] yt_allow = new string[0];   // browser URL-allowlist patterns when YouTube is blocked
        public bool isolate;                 // local only: computer isolated after a ransomware hit

        public bool FilterActive { get { return filter != "off" || safesearch || block.Length > 0 || @lock != "off" || (youtube != null && youtube != "off"); } }
        public string Key() { return string.Join("|", filter, safesearch, @lock, protect, allow_uninstall, string.Join(",", block), string.Join(",", allow), string.Join(",", mgmt), ransom, isolate, img, ext_id, ext_ff, youtube, string.Join(",", yt_allow ?? new string[0])); }

        public static PolicyConfig Load()
        {
            try { return File.Exists(Paths.Policy) ? Json.Parse<PolicyConfig>(File.ReadAllText(Paths.Policy)) : null; } catch { return null; }
        }
        public void Save() { Util.WriteAtomic(Paths.Policy, Json.Write(this)); Util.ProtectSystemOnly(Paths.Policy); }

        public static PolicyConfig From(Dictionary<string, object> d)
        {
            if (d == null) return null;
            Func<string, string[]> arr = k => { object v; return d.TryGetValue(k, out v) && v is System.Collections.ArrayList ? ((System.Collections.ArrayList)v).Cast<object>().Select(Convert.ToString).Where(x => !string.IsNullOrEmpty(x)).ToArray() : new string[0]; };
            return new PolicyConfig
            {
                filter = Json.Str(d, "filter"), safesearch = Json.Bool(d, "safesearch"), block = arr("block"), allow = arr("allow"),
                @lock = Json.Str(d, "lock"), protect = Json.Bool(d, "protect"), allow_uninstall = Json.Bool(d, "allow_uninstall"),
                secret = Json.Str(d, "secret"), mgmt = arr("mgmt"), ransom = !d.ContainsKey("ransom") || Json.Bool(d, "ransom"),
                img = string.IsNullOrEmpty(Json.Str(d, "img")) ? "off" : Json.Str(d, "img"), ext_id = Json.Str(d, "ext_id"), ext_ff = Json.Str(d, "ext_ff"),
                youtube = string.IsNullOrEmpty(Json.Str(d, "youtube")) ? "off" : Json.Str(d, "youtube"), yt_allow = arr("yt_allow"),
            };
        }

        /// <summary>One-time uninstall code: HMAC-SHA256(secret, 10-minute window) → 6 digits; same formula as the console.</summary>
        public static string CodeFor(string secret, long window)
        {
            using (var h = new HMACSHA256(Encoding.UTF8.GetBytes(secret)))
            {
                var b = h.ComputeHash(Encoding.UTF8.GetBytes(window.ToString()));
                var n = ((b[0] & 0x7f) << 24) | (b[1] << 16) | (b[2] << 8) | b[3];
                return (n % 1000000).ToString("D6");
            }
        }
        public bool CodeOk(string code)
        {
            if (string.IsNullOrEmpty(secret) || string.IsNullOrEmpty(code)) return false;
            code = code.Trim().Replace(" ", "");
            var w = Util.Now() / 600;
            for (long i = w - 3; i <= w + 1; i++) if (CodeFor(secret, i) == code) return true;   // ±clock drift
            return false;
        }
    }

    /// <summary>What the agent changed on the PC, so that every change can be undone exactly.</summary>
    public class PolicyState
    {
        public Dictionary<string, string> OrigDns = new Dictionary<string, string>();    // adapter GUID → "dhcp" or "1.2.3.4,5.6.7.8"
        public List<string[]> RegSet = new List<string[]>();                             // [key, name, previous value or "\0" when absent, kind]
        public bool Firewall, Lockdown, ServiceProtected;
        public string Isolated = "";      // why the computer is isolated (ransomware); empty = not isolated
        public long IsolatedAt;
        public static PolicyState Load() { try { return File.Exists(Paths.PolicyState) ? Json.Parse<PolicyState>(File.ReadAllText(Paths.PolicyState)) ?? new PolicyState() : new PolicyState(); } catch { return new PolicyState(); } }
        public void Save() { Util.WriteAtomic(Paths.PolicyState, Json.Write(this)); Util.Protect(Paths.PolicyState); }
    }

    /// <summary>
    /// Applies the policy on the PC (runs in the SYSTEM service, every report):
    ///  • content filter / block list → the local DNS resolver + every adapter's DNS set to it + browser policies that turn off
    ///    their built-in encrypted DNS + a firewall rule that stops programs from using another DNS server;
    ///  • internet lock "full" → Windows Firewall blocks all outgoing traffic except MiroDesk and the remote-control host;
    ///    "allow" → the same, plus the addresses of the allowed sites as the resolver returns them;
    ///  • uninstall protection → the service's permissions deny stop/delete to administrators; the uninstaller needs
    ///    a one-time code from the console (or a console unlock) and asks the service to lift the protection.
    /// Everything is undone by Cleanup() (policy off, approved uninstall).
    /// </summary>
    public static class Enforcer
    {
        public static DnsProxy Proxy;
        static string appliedKey = "";
        static long lastFull;
        static readonly object gate = new object();

        static readonly Dictionary<string, string[]> Upstreams = new Dictionary<string, string[]>
        {
            { "off", new[] { "1.1.1.1", "1.0.0.1" } },
            { "security", new[] { "1.1.1.2", "1.0.0.2" } },            // Cloudflare: malware + phishing
            { "family", new[] { "1.1.1.3", "1.0.0.3" } },              // Cloudflare for Families: + adult content
            { "strict", new[] { "185.228.168.168", "185.228.169.168" } }, // CleanBrowsing Family: + proxies/VPN, mixed content, SafeSearch
        };

        const string SddlDefault = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";
        // administrators may query and start the service, but not stop, reconfigure, delete or change its permissions
        const string SddlProtected = "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

        public static void Apply(PolicyConfig p, AgentState st)
        {
            lock (gate)
            {
                var ps = PolicyState.Load();
                var errors = new List<string>();
                if (!string.IsNullOrEmpty(ps.Isolated))
                {   // isolated after a ransomware hit: everything is blocked except MiroDesk and remote control, until the console releases it
                    p = Json.Parse<PolicyConfig>(Json.Write(p)) ?? new PolicyConfig();
                    p.@lock = "full"; p.isolate = true;
                }
                try { RansomGuard.Apply(p.ransom); } catch (Exception e) { errors.Add("כופרה: " + e.Message); }
                try { ApplyProtection(p, ps); } catch (Exception e) { errors.Add("הגנה: " + e.Message); }
                var key = p.Key();
                var changed = key != appliedKey;
                // the heavy part (adapters, firewall, browsers) when the policy changes, and every 10 minutes to repair tampering
                if (changed || Util.Now() - lastFull > 600)
                {
                    try { ApplyNetwork(p, ps, errors); } catch (Exception e) { errors.Add("רשת: " + e.Message); }
                    appliedKey = key; lastFull = Util.Now();
                    if (changed) Util.Run(Util.Sys("ipconfig.exe"), "/flushdns");
                }
                else if (p.FilterActive && Proxy != null && Proxy.Running) { try { PointAdapters(ps, true); } catch { } }
                ps.Save();
                st.Filter = p.FilterActive && Proxy != null && Proxy.Running ? (p.filter == "off" ? "custom" : p.filter) : "off";
                st.Lock = ps.Lockdown ? p.@lock : "off";
                st.Protected = ps.ServiceProtected;
                st.Isolated = ps.Isolated ?? "";
                st.Ransom = RansomGuard.Running;
                st.PolicyError = string.Join(" · ", errors.Concat(Proxy != null && !string.IsNullOrEmpty(Proxy.Error) ? new[] { Proxy.Error } : new string[0]));
            }
        }

        public static Dictionary<string, object> Status(AgentState st)
        {
            var ps = PolicyState.Load();
            return new Dictionary<string, object> {
                { "filter", st.Filter }, { "lock", st.Lock }, { "dns", Proxy != null && Proxy.Running }, { "firewall", ps.Firewall || ps.Lockdown },
                { "protected", ps.ServiceProtected }, { "browsers", ps.RegSet.Count > 0 }, { "error", st.PolicyError },
                { "ransom", RansomGuard.Running }, { "isolated", ps.Isolated ?? "" }, { "isolated_at", ps.IsolatedAt } };
        }

        public static bool IsIsolated { get { return !string.IsNullOrEmpty(PolicyState.Load().Isolated); } }

        /// <summary>Ransomware hit: remember it (survives restarts); the next Apply cuts the network off.</summary>
        public static void Isolate(string reason)
        {
            lock (gate) { var ps = PolicyState.Load(); ps.Isolated = string.IsNullOrEmpty(reason) ? "ransomware" : reason; ps.IsolatedAt = Util.Now(); ps.Save(); appliedKey = ""; }
            Util.Log("ISOLATED: " + reason);
        }

        /// <summary>Console released the isolation.</summary>
        public static void Release()
        {
            lock (gate) { var ps = PolicyState.Load(); ps.Isolated = ""; ps.IsolatedAt = 0; ps.Save(); appliedKey = ""; }
            Util.Log("isolation released");
        }

        /// <summary>Undo everything (approved uninstall, or no policy). Safe to call more than once.</summary>
        public static void Cleanup()
        {
            lock (gate)
            {
                var ps = PolicyState.Load();
                try { RansomGuard.Stop(); RansomGuard.RemoveCanaries(); } catch { }
                try { SetServiceProtection(false, ps); } catch (Exception e) { Util.Log("cleanup protect: " + e.Message); }
                try { StopProxyAndRestoreDns(ps); } catch (Exception e) { Util.Log("cleanup dns: " + e.Message); }
                try { RemoveFirewall(ps); } catch (Exception e) { Util.Log("cleanup fw: " + e.Message); }
                try { Lockdown(false, null, ps); } catch (Exception e) { Util.Log("cleanup lock: " + e.Message); }
                try { RestoreRegistry(ps); } catch (Exception e) { Util.Log("cleanup reg: " + e.Message); }
                ps.Save();
                appliedKey = "";
                Util.Run(Util.Sys("ipconfig.exe"), "/flushdns");
                Util.Log("policy: everything restored");
            }
        }

        /// <summary>Approved manual upgrade: let administrators stop the service for a while (protection returns afterwards).</summary>
        public static void Unprotect()
        {
            lock (gate) { var ps = PolicyState.Load(); if (ps.ServiceProtected) { try { SetServiceProtection(false, ps); } catch (Exception e) { Util.Log("unprotect: " + e.Message); } ps.Save(); } }
        }

        // ---------- uninstall protection ----------
        static void ApplyProtection(PolicyConfig p, PolicyState ps)
        {
            var want = p.protect && !p.allow_uninstall && !Gate.Unprotected;
            if (want != ps.ServiceProtected) SetServiceProtection(want, ps);
        }

        static void SetServiceProtection(bool on, PolicyState ps)
        {
            string o;
            var rc = Util.Run(Util.Sys("sc.exe"), "sdset MiroDesk " + (on ? SddlProtected : SddlDefault), out o);
            if (rc != 0) throw new Exception("sc sdset " + rc + " " + o.Trim());
            // when protected, restart within seconds if the process is killed
            Util.Run(Util.Sys("sc.exe"), on ? "failure MiroDesk reset= 0 actions= restart/5000/restart/5000/restart/5000" : "failure MiroDesk reset= 86400 actions= restart/60000/restart/60000/restart/60000");
            ps.ServiceProtected = on;
            Util.Log("protection " + (on ? "on" : "off"));
        }

        // ---------- network: resolver, adapters, firewall, browsers ----------
        static void ApplyNetwork(PolicyConfig p, PolicyState ps, List<string> errors)
        {
            if (!p.FilterActive)
            {
                StopProxyAndRestoreDns(ps);
                RemoveFirewall(ps);
                Lockdown(false, null, ps);
                Browsers(p, ps);      // only the image-blurring extension, when it is on
                return;
            }
            var rules = BuildRules(p, ps);
            if (Proxy == null || !Proxy.Running)
            {
                Proxy = new DnsProxy();
                Proxy.OnNewAllowedIps = ips => AllowSites(Proxy.AllowedIps.Keys);
                if (!Proxy.Start()) { errors.Add(Proxy.Error); Proxy = null; StopProxyAndRestoreDns(ps); return; }   // never point DNS at a resolver that is not there
            }
            Proxy.Rules = rules;
            PointAdapters(ps, true);
            DnsGuard(rules, ps);
            Browsers(p, ps);
            if (p.@lock == "off") Lockdown(false, null, ps);
            else
            {
                if (p.@lock == "full" || p.isolate) Proxy.AllowedIps.Clear();
                Lockdown(true, p.isolate ? "isolate" : p.@lock, ps);
            }
        }

        static DnsRules BuildRules(PolicyConfig p, PolicyState ps)
        {
            var r = new DnsRules
            {
                Lock = p.@lock, SafeSearch = p.safesearch, Strict = p.filter == "strict", Level = p.filter ?? "off", YouTube = p.youtube ?? "off",
                Upstream = (Upstreams.ContainsKey(p.filter) ? Upstreams[p.filter] : Upstreams["off"]).Select(IPAddress.Parse).ToArray(),
            };
            foreach (var d in p.block) r.Block.Add(d);
            foreach (var d in p.allow) r.Allow.Add(d);
            foreach (var d in p.mgmt) r.Mgmt.Add(d);
            r.Local = LocalDnsServers(ps).ToArray();
            var suffixes = new List<string>();
            try { var dn = IPGlobalProperties.GetIPGlobalProperties().DomainName; if (!string.IsNullOrEmpty(dn)) suffixes.Add(dn.ToLowerInvariant()); } catch { }
            try { foreach (var n in NetworkInterface.GetAllNetworkInterfaces()) { var s = n.GetIPProperties().DnsSuffix; if (!string.IsNullOrEmpty(s)) suffixes.Add(s.ToLowerInvariant()); } } catch { }
            r.LocalSuffixes = suffixes.Distinct().ToArray();
            return r;
        }

        /// <summary>The network's own DNS servers (from DHCP or the adapter's original static list).</summary>
        static IEnumerable<IPAddress> LocalDnsServers(PolicyState ps)
        {
            var list = new List<IPAddress>();
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"))
                    foreach (var id in k.GetSubKeyNames())
                        using (var i = k.OpenSubKey(id))
                        {
                            string orig;
                            var src = ps.OrigDns.TryGetValue(id.ToLowerInvariant(), out orig) && orig != "dhcp" ? orig : Convert.ToString(i.GetValue("DhcpNameServer") ?? "");
                            foreach (var s in src.Split(new[] { ' ', ',' }, StringSplitOptions.RemoveEmptyEntries))
                            { IPAddress a; if (IPAddress.TryParse(s, out a) && !IPAddress.IsLoopback(a)) list.Add(a); }
                        }
            }
            catch { }
            return list.Distinct().Take(4);
        }

        /// <summary>Points every connected adapter's DNS at 127.0.0.1 / ::1 (remembering the original), or restores it.</summary>
        static void PointAdapters(PolicyState ps, bool toProxy)
        {
            using (var q = new ManagementObjectSearcher("SELECT SettingID, InterfaceIndex FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled=TRUE"))
                foreach (ManagementObject a in q.Get())
                {
                    var id = Convert.ToString(a["SettingID"]).ToLowerInvariant();
                    var idx = Convert.ToString(a["InterfaceIndex"]);
                    string ns;
                    using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\" + id))
                        ns = k == null ? "" : Convert.ToString(k.GetValue("NameServer") ?? "").Trim();
                    if (toProxy)
                    {
                        if (ns == "127.0.0.1") continue;
                        if (!ps.OrigDns.ContainsKey(id)) ps.OrigDns[id] = ns.Length == 0 ? "dhcp" : ns.Replace(' ', ',');
                        Util.Run(Util.Sys("netsh.exe"), "interface ipv4 set dnsservers name=" + idx + " source=static address=127.0.0.1 register=none validate=no");
                        Util.Run(Util.Sys("netsh.exe"), "interface ipv6 set dnsservers name=" + idx + " source=static address=::1 register=none validate=no");
                    }
                    else
                    {
                        string orig;
                        if (!ps.OrigDns.TryGetValue(id, out orig)) { if (ns != "127.0.0.1") continue; orig = "dhcp"; }
                        if (orig == "dhcp") Util.Run(Util.Sys("netsh.exe"), "interface ipv4 set dnsservers name=" + idx + " source=dhcp");
                        else
                        {
                            var l = orig.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries);
                            Util.Run(Util.Sys("netsh.exe"), "interface ipv4 set dnsservers name=" + idx + " source=static address=" + l[0] + " register=primary validate=no");
                            for (int i = 1; i < l.Length; i++) Util.Run(Util.Sys("netsh.exe"), "interface ipv4 add dnsservers name=" + idx + " address=" + l[i] + " index=" + (i + 1) + " validate=no");
                        }
                        Util.Run(Util.Sys("netsh.exe"), "interface ipv6 set dnsservers name=" + idx + " source=dhcp");
                        ps.OrigDns.Remove(id);
                    }
                }
        }

        static void StopProxyAndRestoreDns(PolicyState ps)
        {
            try { PointAdapters(ps, false); } catch (Exception e) { Util.Log("restore dns: " + e.Message); }
            if (Proxy != null) { Proxy.Dispose(); Proxy = null; }
        }

        // ---------- Windows Firewall ----------
        const string RuleDnsUdp = "MiroDesk DNS guard UDP", RuleDnsTcp = "MiroDesk DNS guard TCP", RuleAgent = "MiroDesk agent", RuleHost = "MiroDesk remote host",
            RuleDhcp = "MiroDesk DHCP", RuleSites = "MiroDesk allowed sites", RuleLan = "MiroDesk local network";

        static void Netsh(string args) { string o; var rc = Util.Run(Util.Sys("netsh.exe"), "advfirewall " + args, out o); if (rc != 0 && !args.StartsWith("firewall delete")) Util.Log("netsh " + args + " → " + rc + " " + o.Trim()); }
        static void DelRule(string name) { Netsh("firewall delete rule name=\"" + name + "\""); }

        /// <summary>Programs may not talk to any DNS server except ours (the upstream resolvers and the network's own DNS).</summary>
        static void DnsGuard(DnsRules r, PolicyState ps)
        {
            var keep = r.Upstream.Concat(r.Local).Where(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork).ToList();
            var ranges = string.Join(",", Complement(keep).Concat(new[] { "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" }));
            DelRule(RuleDnsUdp); DelRule(RuleDnsTcp);
            Netsh("firewall add rule name=\"" + RuleDnsUdp + "\" dir=out action=block protocol=UDP remoteport=53,853 remoteip=" + ranges);
            Netsh("firewall add rule name=\"" + RuleDnsTcp + "\" dir=out action=block protocol=TCP remoteport=53,853 remoteip=" + ranges);
            ps.Firewall = true;
        }

        static void RemoveFirewall(PolicyState ps)
        {
            if (!ps.Firewall) return;
            DelRule(RuleDnsUdp); DelRule(RuleDnsTcp);
            ps.Firewall = false;
        }

        /// <summary>IPv4 ranges covering everything except 127.0.0.0/8 and the given addresses (netsh remoteip syntax).</summary>
        public static List<string> Complement(IEnumerable<IPAddress> keep)
        {
            Func<IPAddress, uint> u = a => { var b = a.GetAddressBytes(); return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3]; };
            Func<uint, string> s = x => ((x >> 24) & 255) + "." + ((x >> 16) & 255) + "." + ((x >> 8) & 255) + "." + (x & 255);
            var holes = keep.Select(u).Concat(new uint[0]).Distinct().OrderBy(x => x).ToList();
            var outR = new List<string>();
            uint start = 1;   // 0.0.0.1
            var excl = new List<Tuple<uint, uint>> { Tuple.Create(0x7F000000u, 0x7FFFFFFFu) };
            foreach (var h in holes) excl.Add(Tuple.Create(h, h));
            foreach (var e in excl.OrderBy(x => x.Item1))
            {
                if (e.Item1 > start) outR.Add(s(start) + "-" + s(e.Item1 - 1));
                if (e.Item2 >= start) start = e.Item2 == uint.MaxValue ? uint.MaxValue : e.Item2 + 1;
            }
            if (start < uint.MaxValue) outR.Add(s(start) + "-255.255.255.255");
            return outR;
        }

        /// <summary>Internet lock: block all outgoing traffic except MiroDesk, the remote-control host and DHCP.</summary>
        static void Lockdown(bool on, string mode, PolicyState ps)
        {
            if (!on)
            {
                if (!ps.Lockdown) return;
                Netsh("set allprofiles firewallpolicy blockinbound,allowoutbound");
                foreach (var n in new[] { RuleAgent, RuleHost, RuleDhcp, RuleSites, RuleLan }) DelRule(n);
                ps.Lockdown = false;
                if (Proxy != null) Proxy.AllowedIps.Clear();
                Util.Log("internet lock off");
                return;
            }
            if (!ps.Lockdown)
            {
                foreach (var n in new[] { RuleAgent, RuleHost, RuleDhcp, RuleLan }) DelRule(n);
                Netsh("firewall add rule name=\"" + RuleAgent + "\" dir=out action=allow program=\"" + Path.Combine(Paths.AppDir, "MiroDesk.exe") + "\"");
                var host = RustDeskHost.Exe;
                if (host != null) Netsh("firewall add rule name=\"" + RuleHost + "\" dir=out action=allow program=\"" + host + "\"");
                Netsh("firewall add rule name=\"" + RuleDhcp + "\" dir=out action=allow protocol=UDP localport=68 remoteport=67");
                Netsh("set allprofiles state on");
                Netsh("set allprofiles firewallpolicy blockinbound,blockoutbound");
                ps.Lockdown = true;
                Util.Log("internet lock on (" + mode + ")");
            }
            // local network (printers, file shares) stays open, except when the computer is isolated after a ransomware hit
            DelRule(RuleLan);
            if (mode != "isolate") Netsh("firewall add rule name=\"" + RuleLan + "\" dir=out action=allow remoteip=localsubnet");
            if (mode == "allow") AllowSites(Proxy != null ? Proxy.AllowedIps.Keys : (IEnumerable<string>)new string[0]);
            else DelRule(RuleSites);
        }

        static readonly object sitesLock = new object();
        static string sitesKey = "";
        /// <summary>Allow-list lock: the addresses the resolver returned for allowed sites may pass the firewall.</summary>
        static void AllowSites(IEnumerable<string> ips)
        {
            lock (sitesLock)
            {
                var l = ips.Distinct().OrderBy(x => x).Take(1500).ToList();
                var key = string.Join(",", l);
                if (key == sitesKey) return;
                sitesKey = key;
                DelRule(RuleSites);
                if (l.Count > 0) Netsh("firewall add rule name=\"" + RuleSites + "\" dir=out action=allow remoteip=" + key);
            }
        }

        // ---------- browser policies ----------
        static void Browsers(PolicyConfig p, PolicyState ps)
        {
            var want = new List<string[]>();     // key, name, value, kind (s|d)
            var ext = p.img != "off" && System.Text.RegularExpressions.Regex.IsMatch(p.ext_id ?? "", "^[a-p]{32}$");
            foreach (var b in new[] { @"SOFTWARE\Policies\Google\Chrome", @"SOFTWARE\Policies\Microsoft\Edge", @"SOFTWARE\Policies\BraveSoftware\Brave" })
            {
                if (ext)
                {   // SafeView: installed by policy (the user can't remove it), settings read by the extension from managed storage
                    want.Add(new[] { b + @"\ExtensionInstallForcelist", "7701", p.ext_id + ";https://clients2.google.com/service/update2/crx", "s" });
                    want.Add(new[] { b + @"\3rdparty\extensions\" + p.ext_id + @"\policy", "enabled", "1", "d" });
                    want.Add(new[] { b + @"\3rdparty\extensions\" + p.ext_id + @"\policy", "level", p.img == "strict" || p.filter == "strict" ? "strict" : "normal", "s" });
                    // extensions don't run in private windows, so those are turned off while blurring is on
                    if (p.filter != "strict") want.Add(new[] { b, b.Contains("Edge") ? "InPrivateModeAvailability" : "IncognitoModeAvailability", "1", "d" });
                }
                if (!p.FilterActive) continue;
                // YouTube: Restricted Mode, or blocked in the browser with allowed videos / playlists
                if (p.youtube == "moderate" || p.youtube == "strict") want.Add(new[] { b, "ForceYouTubeRestrict", p.youtube == "strict" ? "2" : "1", "d" });
                if (p.youtube == "block")
                {
                    var n = 7701;
                    foreach (var u in new[] { "youtube.com", "youtu.be", "youtube-nocookie.com" }) want.Add(new[] { b + @"\URLBlocklist", (n++).ToString(), u, "s" });
                    n = 7701;
                    foreach (var u in (p.yt_allow ?? new string[0]).Take(300)) want.Add(new[] { b + @"\URLAllowlist", (n++).ToString(), u, "s" });
                }
                want.Add(new[] { b, "DnsOverHttpsMode", "off", "s" });
                want.Add(new[] { b, "BuiltInDnsClientEnabled", "0", "d" });
                if (p.safesearch || p.filter == "family" || p.filter == "strict")
                {
                    want.Add(new[] { b, "ForceGoogleSafeSearch", "1", "d" });
                    if (p.youtube == "off") want.Add(new[] { b, "ForceYouTubeRestrict", p.filter == "strict" ? "2" : "1", "d" });
                    if (b.Contains("Edge")) want.Add(new[] { b, "ForceBingSafeSearch", "2", "d" });
                }
                if (p.filter == "strict") want.Add(new[] { b, b.Contains("Edge") ? "InPrivateModeAvailability" : "IncognitoModeAvailability", "1", "d" });
            }
            const string ff = @"SOFTWARE\Policies\Mozilla\Firefox";
            if (p.img != "off" && System.Text.RegularExpressions.Regex.IsMatch(p.ext_ff ?? "", @"^([A-Za-z0-9._+-]+@[A-Za-z0-9.-]+|\{[0-9A-Fa-f-]{36}\})$"))
            {   // SafeView for Firefox: force-installed from addons.mozilla.org, allowed in private windows (Firefox can do that by policy,
                // so private browsing stays on), settings through the "3rdparty" policy (managed storage)
                want.Add(new[] { ff, "ExtensionSettings", FirefoxExtensionSettings(p.ext_ff), "m" });
                want.Add(new[] { ff + @"\3rdparty\Extensions\" + p.ext_ff, "enabled", "1", "d" });
                want.Add(new[] { ff + @"\3rdparty\Extensions\" + p.ext_ff, "level", p.img == "strict" || p.filter == "strict" ? "strict" : "normal", "s" });
            }
            if (p.FilterActive) {
            want.Add(new[] { @"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", "Enabled", "0", "d" });
            want.Add(new[] { @"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", "Locked", "1", "d" });
            if (p.filter == "strict") want.Add(new[] { @"SOFTWARE\Policies\Mozilla\Firefox", "DisablePrivateBrowsing", "1", "d" });
            }

            // undo what is no longer wanted
            foreach (var old in ps.RegSet.ToList())
                if (!want.Any(w => w[0] == old[0] && w[1] == old[1])) { RestoreOne(old); ps.RegSet.Remove(old); }
            foreach (var w in want)
            {
                using (var k = Registry.LocalMachine.CreateSubKey(w[0]))
                {
                    var cur = k.GetValue(w[1]);
                    var curS = cur is string[] ? string.Join("\n", (string[])cur) : Convert.ToString(cur);
                    if (!ps.RegSet.Any(o => o[0] == w[0] && o[1] == w[1])) ps.RegSet.Add(new[] { w[0], w[1], cur == null ? "\0" : curS, w[3] });
                    if (w[3] == "d") { if (!(cur is int) || (int)cur != int.Parse(w[2])) k.SetValue(w[1], int.Parse(w[2]), RegistryValueKind.DWord); }
                    else if (w[3] == "m") { if (curS != w[2]) k.SetValue(w[1], w[2].Split('\n'), RegistryValueKind.MultiString); }
                    else if (curS != w[2]) k.SetValue(w[1], w[2], RegistryValueKind.String);
                }
            }
        }

        /// <summary>Firefox ExtensionSettings (one JSON value): SafeView force-installed. Entries another tool put there for other
        /// extensions are kept; the value as it was is put back when SafeView is turned off.</summary>
        static string FirefoxExtensionSettings(string id)
        {
            var d = new Dictionary<string, object>();
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Mozilla\Firefox"))
                {
                    var cur = k == null ? null : k.GetValue("ExtensionSettings");
                    var txt = cur is string[] ? string.Join("\n", (string[])cur) : cur as string;
                    if (!string.IsNullOrEmpty(txt))
                    {
                        var old = Json.Obj(txt);
                        if (old != null) foreach (var kv in old) if (kv.Key != id) d[kv.Key] = kv.Value;
                    }
                }
            }
            catch { }
            d[id] = new Dictionary<string, object> {
                { "installation_mode", "force_installed" },
                { "install_url", "https://addons.mozilla.org/firefox/downloads/latest/" + id + "/latest.xpi" },
                { "private_browsing", true } };
            return Json.Write(d);
        }

        static void RestoreRegistry(PolicyState ps)
        {
            foreach (var o in ps.RegSet) RestoreOne(o);
            ps.RegSet.Clear();
        }

        static void RestoreOne(string[] o)
        {
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(o[0], true))
                {
                    if (k == null) return;
                    if (o[2] == "\0") k.DeleteValue(o[1], false);
                    else if (o[3] == "d") k.SetValue(o[1], int.Parse(o[2]), RegistryValueKind.DWord);
                    else if (o[3] == "m") k.SetValue(o[1], o[2].Split('\n'), RegistryValueKind.MultiString);
                    else k.SetValue(o[1], o[2], RegistryValueKind.String);
                }
            }
            catch (Exception e) { Util.Log("restore " + o[0] + "\\" + o[1] + ": " + e.Message); }
        }
    }
}
