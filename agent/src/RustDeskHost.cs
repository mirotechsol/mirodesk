using System;
using System.Diagnostics;
using System.IO;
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
