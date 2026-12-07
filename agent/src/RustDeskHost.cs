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
                var branded = Branded;
                if (branded != null) return branded;
                var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                foreach (var p in new[] { Path.Combine(pf, "Mirotech", "Mirotech.exe"), Path.Combine(pf, "RustDesk", "rustdesk.exe") })
                    if (File.Exists(p)) return p;
                return null;
            }
        }
        public static bool Present { get { return Exe != null; } }

        /// <summary>"MiroDesk by Mirotech Solutions" – our RustDesk build (Hebrew, our logo, server and key built in), from
        /// github.com/mirotechsol/mirodesk-rustdesk. Internal name MiroDeskRemote (the agent itself is MiroDesk).</summary>
        public static string Branded
        {
            get
            {
                var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                foreach (var p in new[] { Path.Combine(pf, "MiroDeskRemote", "MiroDeskRemote.exe") })
                    if (File.Exists(p)) return p;
                return null;
            }
        }
        const string BrandedUrl = "https://github.com/mirotechsol/mirodesk-rustdesk/releases/download/mirotech/MiroDesk-Setup.exe";
        // earlier names of our build (1.2.7 installed "Mirotech"); removed once MiroDeskRemote is in
        static string OldBranded { get { var p = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Mirotech", "Mirotech.exe"); return File.Exists(p) ? p : null; } }

        /// <summary>
        /// Puts the MiroDesk remote build on the computer. A stock RustDesk that points at our server (installed by an older
        /// MiroDesk) is removed afterwards, so the computer has one ID. Returns true when it was installed now.
        /// </summary>
        public static bool EnsureBranded(string ourServer)
        {
            if (Branded != null) return false;
            var stock = Exe;
            var dir = Path.Combine(Paths.Root, "update");
            Directory.CreateDirectory(dir);
            var file = Path.Combine(dir, "mirodesk-remote-setup.exe");
            try
            {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
                string sha;
                using (var wc = new WebClient()) { wc.Headers["User-Agent"] = "MiroDesk"; sha = wc.DownloadString(BrandedUrl + ".sha256").Trim().Split(' ')[0].ToLowerInvariant(); }
                if (!Regex.IsMatch(sha, "^[0-9a-f]{64}$")) throw new Exception("no checksum for the MiroDesk build");
                Download(BrandedUrl, sha, file);
                using (var p = Process.Start(new ProcessStartInfo(file, "--silent-install") { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = dir }))
                    p.WaitForExit(120000);
                for (int i = 0; i < 60 && Branded == null; i++) System.Threading.Thread.Sleep(2000);
                if (Branded == null) throw new Exception("MiroDesk remote was not installed");
                System.Threading.Thread.Sleep(5000);
                if (!Array.Exists(System.ServiceProcess.ServiceController.GetServices(), x => x.ServiceName.Equals("MiroDeskRemote", StringComparison.OrdinalIgnoreCase))) Run("--install-service", 60000);
                Util.Log("rustdesk: MiroDesk build installed " + (GetVersion() ?? ""));
                if (OldBranded != null) RemoveStock(OldBranded);
                if (stock != null && stock.EndsWith("rustdesk.exe", StringComparison.OrdinalIgnoreCase) && StockIsOurs(ourServer)) RemoveStock(stock);
                return true;
            }
            catch (Exception e) { Util.Log("rustdesk: MiroDesk build: " + e.Message); return false; }
            finally { try { File.Delete(file); } catch { } }
        }

        static void Download(string url, string sha, string file)
        {
            Util.Log("rustdesk: downloading " + url);
            using (var wc = new WebClient()) { wc.Headers["User-Agent"] = "MiroDesk"; wc.DownloadFile(url, file); }
            var head = new byte[2];
            using (var fs = File.OpenRead(file)) fs.Read(head, 0, 2);
            if (new FileInfo(file).Length < 1000000 || head[0] != 'M' || head[1] != 'Z') throw new Exception("the download is not a Windows program");
            if (sha == null) return;
            string got;
            using (var h = SHA256.Create()) using (var fs = File.OpenRead(file)) got = BitConverter.ToString(h.ComputeHash(fs)).Replace("-", "").ToLowerInvariant();
            if (got != sha) throw new Exception("SHA-256 mismatch");
        }

        /// <summary>The stock RustDesk service config points at our server (we set it up), so it is ours to remove.</summary>
        static bool StockIsOurs(string server)
        {
            if (string.IsNullOrEmpty(server)) return false;
            var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            foreach (var f in new[] { Path.Combine(win, @"ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config\RustDesk2.toml"),
                                      Path.Combine(win, @"System32\config\systemprofile\AppData\Roaming\RustDesk\config\RustDesk2.toml") })
                try { if (File.Exists(f) && File.ReadAllText(f).Contains(server)) return true; } catch { }
            return false;
        }

        /// <summary>After the switch: a stock RustDesk that we set up is removed (one ID per computer).</summary>
        public static void RemoveStockIfOurs(string server)
        {
            var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            var stock = Path.Combine(pf, "RustDesk", "rustdesk.exe");
            if (Branded != null && File.Exists(stock) && StockIsOurs(server)) RemoveStock(stock);
            if (Branded != null && OldBranded != null) RemoveStock(OldBranded);
        }

        static void RemoveStock(string stock)
        {
            try
            {
                using (var p = Process.Start(new ProcessStartInfo(stock, "--uninstall") { UseShellExecute = false, CreateNoWindow = true }))
                    p.WaitForExit(120000);
                Util.Log("rustdesk: stock RustDesk removed (replaced by the MiroDesk build)");
            }
            catch (Exception e) { Util.Log("rustdesk: remove stock: " + e.Message); }
        }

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
            if (Exe == null) return;
            if (Branded == null && !string.IsNullOrEmpty(server))
            {   // our build has server and key compiled in
                Run("--option custom-rendezvous-server " + server);
                if (!string.IsNullOrEmpty(key)) Run("--option key " + key);
            }
            // only permanent-password access from the panel; no click-to-accept from strangers
            Run("--option verification-method use-permanent-password");
        }
    }
}
