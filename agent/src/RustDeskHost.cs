using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace MiroDesk
{
    /// <summary>
    /// Bridge to the embedded remote-control host: the MiroDesk build of RustDesk (incoming-only),
    /// installed by the setup under {app}\host. Falls back to a stock RustDesk install for testing.
    /// Uses RustDesk's documented command line: --get-id, --password, --option, --version.
    /// </summary>
    public static class RustDeskHost
    {
        public static string Exe
        {
            get
            {
                var mine = Path.Combine(Paths.AppDir, "host", "MiroDeskHost.exe");
                if (File.Exists(mine)) return mine;
                var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                foreach (var p in new[] { Path.Combine(pf, "MiroDeskHost", "MiroDeskHost.exe"), Path.Combine(pf, "RustDesk", "rustdesk.exe") })
                    if (File.Exists(p)) return p;
                return null;
            }
        }
        public static bool Present { get { return Exe != null; } }

        /// <summary>
        /// Until the MiroDesk build of RustDesk ships inside the installer (phase 3), a computer without RustDesk gets the
        /// official RustDesk release from GitHub, installed silently as a service. Returns true when it was installed now.
        /// </summary>
        public static bool EnsureInstalled()
        {
            if (Present) return false;
            var dir = Path.Combine(Paths.Root, "update");
            Directory.CreateDirectory(dir);
            var file = Path.Combine(dir, "rustdesk-setup.exe");
            try
            {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
                string url = null, sha = null;
                // newest release: the API (with the file's SHA-256), else the github.com redirect to the tag
                try
                {
                    var j = Json.Obj(Get("https://api.github.com/repos/rustdesk/rustdesk/releases/latest"));
                    var assets = j["assets"] as System.Collections.ArrayList;
                    foreach (System.Collections.Generic.Dictionary<string, object> a in assets)
                    {
                        var name = Json.Str(a, "name");
                        if (!Regex.IsMatch(name, @"^rustdesk-\d+\.\d+\.\d+-x86_64\.exe$", RegexOptions.IgnoreCase)) continue;
                        url = Json.Str(a, "browser_download_url");
                        var dg = Json.Str(a, "digest");
                        if (dg.StartsWith("sha256:")) sha = dg.Substring(7).ToLowerInvariant();
                        break;
                    }
                }
                catch (Exception e) { Util.Log("rustdesk: release api: " + e.Message); }
                if (url == null)
                {
                    var req = (HttpWebRequest)WebRequest.Create("https://github.com/rustdesk/rustdesk/releases/latest");
                    req.AllowAutoRedirect = false; req.UserAgent = "MiroDesk"; req.Timeout = 30000;
                    using (var r = (HttpWebResponse)req.GetResponse())
                    {
                        var m = Regex.Match(r.Headers["Location"] ?? "", @"/tag/v?(\d+\.\d+\.\d+)$");
                        if (!m.Success) throw new Exception("no RustDesk release found");
                        url = "https://github.com/rustdesk/rustdesk/releases/download/" + m.Groups[1].Value + "/rustdesk-" + m.Groups[1].Value + "-x86_64.exe";
                    }
                }
                Util.Log("rustdesk: downloading " + url);
                using (var wc = new WebClient()) { wc.Headers["User-Agent"] = "MiroDesk"; wc.DownloadFile(url, file); }
                var head = new byte[2];
                using (var fs = File.OpenRead(file)) fs.Read(head, 0, 2);
                if (new FileInfo(file).Length < 1000000 || head[0] != 'M' || head[1] != 'Z') throw new Exception("the download is not a Windows program");
                if (sha != null)
                {
                    string got;
                    using (var h = SHA256.Create()) using (var fs = File.OpenRead(file)) got = BitConverter.ToString(h.ComputeHash(fs)).Replace("-", "").ToLowerInvariant();
                    if (got != sha) throw new Exception("SHA-256 mismatch");
                }
                using (var p = Process.Start(new ProcessStartInfo(file, "--silent-install") { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = dir }))
                    p.WaitForExit(120000);
                // the installer returns before it finishes copying: wait for rustdesk.exe
                for (int i = 0; i < 60 && !Present; i++) System.Threading.Thread.Sleep(2000);
                if (!Present) throw new Exception("RustDesk was not installed");
                if (Exe.EndsWith("rustdesk.exe", StringComparison.OrdinalIgnoreCase))
                {
                    System.Threading.Thread.Sleep(5000);
                    var svc = Array.Exists(System.ServiceProcess.ServiceController.GetServices(), x => x.ServiceName.Equals("RustDesk", StringComparison.OrdinalIgnoreCase));
                    if (!svc) Run("--install-service", 60000);
                }
                Util.Log("rustdesk: installed " + (GetVersion() ?? ""));
                return true;
            }
            catch (Exception e) { Util.Log("rustdesk: install failed: " + e.Message); return false; }
            finally { try { File.Delete(file); } catch { } }
        }
        static string Get(string url)
        {
            var req = (HttpWebRequest)WebRequest.Create(url);
            req.UserAgent = "MiroDesk"; req.Accept = "application/vnd.github+json"; req.Timeout = 30000;
            using (var r = req.GetResponse()) using (var sr = new StreamReader(r.GetResponseStream())) return sr.ReadToEnd();
        }

        static string Run(string args, int timeoutMs = 20000)
        {
            var exe = Exe;
            if (exe == null) return null;
            try
            {
                var psi = new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
                using (var p = Process.Start(psi))
                {
                    var o = p.StandardOutput.ReadToEndAsync();
                    if (!p.WaitForExit(timeoutMs)) { try { p.Kill(); } catch { } return null; }
                    return (o.Result ?? "").Trim();
                }
            }
            catch (Exception e) { Util.Log("rustdesk " + args.Split(' ')[0] + ": " + e.Message); return null; }
        }

        public static string GetId()
        {
            var o = Run("--get-id");
            if (string.IsNullOrEmpty(o)) return null;
            var m = Regex.Match(o, @"\b(\d{8,12})\b");
            return m.Success ? m.Groups[1].Value : null;
        }
        public static string GetVersion()
        {
            var o = Run("--version");
            if (string.IsNullOrEmpty(o)) return null;
            var m = Regex.Match(o, @"\d+\.\d+\.\d+");
            return m.Success ? m.Value : null;
        }
        /// <summary>Sets the permanent password (needs admin – the service runs as SYSTEM).</summary>
        public static bool SetPassword(string pw)
        {
            var o = Run("--password " + pw);
            return o != null && (o.Length == 0 || o.IndexOf("Done", StringComparison.OrdinalIgnoreCase) >= 0);
        }
        /// <summary>Points a stock RustDesk at our own server. The MiroDesk build has these values compiled in.</summary>
        public static void ApplyServer(string server, string key)
        {
            if (string.IsNullOrEmpty(server) || Exe == null || Exe.EndsWith("MiroDeskHost.exe", StringComparison.OrdinalIgnoreCase)) return;
            Run("--option custom-rendezvous-server " + server);
            if (!string.IsNullOrEmpty(key)) Run("--option key " + key);
            // only permanent-password access from the panel; no click-to-accept from strangers
            Run("--option verification-method use-permanent-password");
        }
    }
}
