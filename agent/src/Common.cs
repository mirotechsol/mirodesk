using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Web.Script.Serialization;

namespace MiroDesk
{
    public static class Paths
    {
        public static readonly string Root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "MiroDesk");
        public static string Config { get { return Path.Combine(Root, "config.json"); } }
        public static string State { get { return Path.Combine(Root, "status.json"); } }
        public static string Watermark { get { return Path.Combine(Root, "watermark.json"); } }
        public static string Logo { get { return Path.Combine(Root, "logo.png"); } }
        public static string Inbox { get { return Path.Combine(Root, "inbox"); } }
        public static string Logs { get { return Path.Combine(Root, "logs"); } }
        public static string Policy { get { return Path.Combine(Root, "policy.json"); } }          // SYSTEM only (holds the uninstall secret)
        public static string PolicyState { get { return Path.Combine(Root, "policy-state.json"); } } // what we changed, so it can be restored
        public static string Gate { get { return Path.Combine(Root, "gate"); } }                    // uninstall / upgrade requests (admins write)
        public static string Update { get { return Path.Combine(Root, "update"); } }
        public static string AppDir { get { return Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location); } }
        public static void Ensure()
        {
            foreach (var d in new[] { Root, Inbox, Logs, Gate }) Directory.CreateDirectory(d);
        }
    }

    /// <summary>Written by the installer (--configure) and the service. Readable by SYSTEM/admins only (token).</summary>
    public class AgentConfig
    {
        public string Server = "";
        public string Code = "";        // customer enroll code from the install link (M + 19 chars)
        public string Guid = "";        // this PC's identity, created once
        public string Token = "";       // bearer token returned by /api/agent/enroll
        public string Proxy = "";       // empty = system proxy; "none" = direct
        public string Label = "";       // computer name typed in the installer (Hebrew), shown in the console
        public bool LabelPending;       // not yet sent to the cloud
        public bool Valid { get { return (Server.StartsWith("https://") || Server.StartsWith("http://localhost")) && (Token.Length > 0 || IsCode(Code)); } }
        public static bool IsCode(string s)
        {
            if (s == null || s.Length != 20 || s[0] != 'M') return false;
            for (int i = 1; i < 20; i++) { var c = s[i]; if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))) return false; }
            return true;
        }
        public static AgentConfig Load()
        {
            try { return Json.Parse<AgentConfig>(File.ReadAllText(Paths.Config)) ?? new AgentConfig(); }
            catch { return new AgentConfig(); }
        }
        public void Save() { Util.WriteAtomic(Paths.Config, Json.Write(this)); Util.Protect(Paths.Config); }
    }

    /// <summary>Shared with the tray (status.json is world-readable, holds no secrets).</summary>
    public class AgentState
    {
        public string Version = Util.Version;
        public bool CloudOk;
        public long LastContact;
        public long LastInventory;
        public string Customer = "";
        public string Error = "";
        public string RdId = "";
        public long RdInstallTry;       // last attempt to install RustDesk (none on the computer)
        public string Label = "";       // display name from the console (shown on the watermark)
        public bool Revoked;
        public string LatestVersion = "";
        public string UpdateStatus = "";
        public long LastUpdateTry;
        public long LatestSeenAt;
        public string Filter = "off";   // content filter actually applied
        public string Lock = "off";     // internet lock actually applied
        public bool Protected;          // uninstall protection active
        public bool Ransom;             // anti-ransomware watching
        public string Isolated = "";    // isolated after a ransomware hit (reason), until the console releases it
        public string PolicyError = "";
        public string ReportUrl = "";   // service-call page for this computer (tray: פתיחת קריאה)
        public string SupportPhone = "";
        public int Health = -1;           // computer health 0–100 from the console (-1 = unknown)
        public string HealthLevel = "";   // good | fair | bad
        public string[] HealthWhy = new string[0];
        public static AgentState Load()
        {
            try { return Json.Parse<AgentState>(File.ReadAllText(Paths.State)) ?? new AgentState(); }
            catch { return new AgentState(); }
        }
        public void Save() { Util.WriteAtomic(Paths.State, Json.Write(this)); }
    }

    /// <summary>Watermark settings from the panel, written by the service, drawn by the tray in every user session.</summary>
    public class WatermarkConfig
    {
        public bool enabled;
        public string company = "";
        public string phone = "";
        public string line = "";
        public string customer = "";
        public string position = "br";
        public int opacity = 35;
        public int logo_ver;
        public string Key() { return string.Join("|", enabled, company, phone, line, position, opacity, logo_ver); }
        public static WatermarkConfig Load()
        {
            try { return Json.Parse<WatermarkConfig>(File.ReadAllText(Paths.Watermark)); } catch { return null; }
        }
    }

    public static class Json
    {
        static readonly JavaScriptSerializer S = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024, RecursionLimit = 64 };
        public static string Write(object o) { return S.Serialize(o); }
        public static T Parse<T>(string s) { return S.Deserialize<T>(s); }
        public static Dictionary<string, object> Obj(string s) { return S.Deserialize<Dictionary<string, object>>(s); }
        public static string Str(Dictionary<string, object> d, string k) { object v; return d != null && d.TryGetValue(k, out v) && v != null ? Convert.ToString(v) : ""; }
        public static int Int(Dictionary<string, object> d, string k, int def) { object v; try { return d != null && d.TryGetValue(k, out v) && v != null ? Convert.ToInt32(v) : def; } catch { return def; } }
        public static bool Bool(Dictionary<string, object> d, string k) { object v; return d != null && d.TryGetValue(k, out v) && v is bool && (bool)v; }
        public static Dictionary<string, object> Sub(Dictionary<string, object> d, string k) { object v; return d != null && d.TryGetValue(k, out v) ? v as Dictionary<string, object> : null; }
    }

    public static class Util
    {
        public static string Version { get { var v = Assembly.GetExecutingAssembly().GetName().Version; return v.Major + "." + v.Minor + "." + v.Build; } }
        public static long Now() { return DateTimeOffset.UtcNow.ToUnixTimeSeconds(); }
        public static void WriteAtomic(string path, string text)
        {
            var tmp = path + ".tmp";
            File.WriteAllText(tmp, text, new UTF8Encoding(false));
            if (File.Exists(path)) File.Replace(tmp, path, null); else File.Move(tmp, path);
        }
        /// <summary>config.json holds the agent token: SYSTEM and Administrators only.</summary>
        public static void Protect(string path)
        {
            try
            {
                var fs = new System.Security.AccessControl.FileSecurity();
                fs.SetAccessRuleProtection(true, false);
                foreach (var sid in new[] { System.Security.Principal.WellKnownSidType.LocalSystemSid, System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid })
                    fs.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(new System.Security.Principal.SecurityIdentifier(sid, null),
                        System.Security.AccessControl.FileSystemRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
                File.SetAccessControl(path, fs);
            }
            catch (Exception e) { Log("protect config: " + e.Message); }
        }
        /// <summary>policy.json holds the uninstall secret: SYSTEM only, so a local admin cannot read it.</summary>
        public static void ProtectSystemOnly(string path)
        {
            try
            {
                var fs = new System.Security.AccessControl.FileSecurity();
                fs.SetAccessRuleProtection(true, false);
                fs.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.LocalSystemSid, null),
                    System.Security.AccessControl.FileSystemRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
                File.SetAccessControl(path, fs);
            }
            catch (Exception e) { Log("protect policy: " + e.Message); }
        }
        /// <summary>Runs a console tool hidden and returns its exit code (output in 'output').</summary>
        public static int Run(string exe, string args, out string output, int timeoutMs = 30000)
        {
            output = "";
            try
            {
                var psi = new System.Diagnostics.ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
                using (var p = System.Diagnostics.Process.Start(psi))
                {
                    var o = p.StandardOutput.ReadToEndAsync(); var e = p.StandardError.ReadToEndAsync();
                    if (!p.WaitForExit(timeoutMs)) { try { p.Kill(); } catch { } return -1; }
                    output = o.Result + e.Result;
                    return p.ExitCode;
                }
            }
            catch (Exception ex) { output = ex.Message; return -1; }
        }
        public static int Run(string exe, string args) { string o; return Run(exe, args, out o); }
        public static string Sys(string exe) { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), exe); }
        /// <summary>The PC's LAN IPv4 address(es) for the watermark: connected physical/Wi-Fi adapters with a gateway first; at most two.</summary>
        public static string LocalIPv4()
        {
            try
            {
                var list = new List<KeyValuePair<int, string>>();
                foreach (var n in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (n.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) continue;
                    var t = n.NetworkInterfaceType;
                    if (t == System.Net.NetworkInformation.NetworkInterfaceType.Loopback || t == System.Net.NetworkInformation.NetworkInterfaceType.Tunnel) continue;
                    var d = (n.Description + " " + n.Name).ToLowerInvariant();
                    if (d.Contains("virtual") || d.Contains("hyper-v") || d.Contains("vmware") || d.Contains("vethernet") || d.Contains("loopback") || d.Contains("bluetooth")) continue;
                    var p = n.GetIPProperties();
                    var gw = p.GatewayAddresses.Any(g => g.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && !g.Address.Equals(System.Net.IPAddress.Any));
                    foreach (var a in p.UnicastAddresses)
                    {
                        if (a.Address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
                        var ip = a.Address.ToString();
                        if (ip.StartsWith("169.254.") || ip.StartsWith("127.")) continue;
                        list.Add(new KeyValuePair<int, string>(gw ? 0 : 1, ip));
                    }
                }
                return string.Join(" · ", list.OrderBy(x => x.Key).Select(x => x.Value).Distinct().Take(2));
            }
            catch { return ""; }
        }
        static readonly object logLock = new object();
        public static void Log(string msg)
        {
            try
            {
                lock (logLock)
                {
                    Directory.CreateDirectory(Paths.Logs);
                    var f = Path.Combine(Paths.Logs, "agent-" + DateTime.Now.ToString("yyyy-MM") + ".log");
                    File.AppendAllText(f, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + msg + Environment.NewLine);
                }
            }
            catch { }
        }
        public static string RandomPassword(int n)
        {
            const string a = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
            var b = new byte[n];
            using (var rng = System.Security.Cryptography.RandomNumberGenerator.Create()) rng.GetBytes(b);
            var sb = new StringBuilder();
            foreach (var x in b) sb.Append(a[x % a.Length]);
            return sb.ToString();
        }
    }
}

namespace MiroDesk
{
    /// <summary>App icon embedded in the exe (assets/icon-256.png); used by the tray and as the default watermark logo.</summary>
    static class Brand
    {
        static System.Drawing.Image _icon;
        public static System.Drawing.Image Icon()
        {
            if (_icon != null) return _icon;
            try
            {
                using (var s = typeof(Brand).Assembly.GetManifestResourceStream("MiroDesk.icon.png"))
                    if (s != null) { var ms = new System.IO.MemoryStream(); s.CopyTo(ms); _icon = System.Drawing.Image.FromStream(ms); }
            }
            catch { }
            return _icon;
        }
    }
}
