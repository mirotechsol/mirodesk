using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace MiroDesk
{
    /// <summary>
    /// In-place updates without uninstalling (same as OmniPrint): the service downloads the new installer from our
    /// server and runs it silently as SYSTEM. The installer keeps config.json and policy.json, replaces the files
    /// and restarts the service; the new service then reopens the tray in every logged-on user session.
    /// </summary>
    public static class Updater
    {
        static string Marker { get { return Path.Combine(Paths.Update, "relaunch-tray"); } }

        public static bool IsNewer(string latest)
        {
            Version l, c;
            return Version.TryParse(latest ?? "", out l) && Version.TryParse(Util.Version, out c) && l > c;
        }

        public static void Start(AgentConfig cfg, string url, string sha256, string version)
        {
            Directory.CreateDirectory(Paths.Update);
            var file = Path.Combine(Paths.Update, "MiroDesk_Setup.exe");
            try { if (File.Exists(file)) File.Delete(file); } catch { }
            int code;
            using (var c = new Cloud(cfg, 600)) code = c.Download(url, file);
            if (code != 200) throw new Exception("הורדת העדכון נכשלה (HTTP " + code + ")");

            // a Windows executable of a reasonable size (web filters sometimes return an HTML block page)
            var info = new FileInfo(file);
            var head = new byte[2];
            using (var fs = File.OpenRead(file)) fs.Read(head, 0, 2);
            if (info.Length < 300000 || head[0] != 'M' || head[1] != 'Z') { try { File.Delete(file); } catch { } throw new Exception("הקובץ שהתקבל אינו קובץ התקנה"); }
            if (!string.IsNullOrEmpty(sha256))
            {
                string got;
                using (var h = SHA256.Create()) using (var fs = File.OpenRead(file)) got = BitConverter.ToString(h.ComputeHash(fs)).Replace("-", "").ToLowerInvariant();
                if (got != sha256.ToLowerInvariant()) { try { File.Delete(file); } catch { } throw new Exception("חתימת קובץ העדכון לא תואמת"); }
            }

            File.WriteAllText(Marker, Util.Version);
            Util.Log("update: starting installer " + version);
            Process.Start(new ProcessStartInfo(file, "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- /LOG=\"" + Path.Combine(Paths.Update, "setup.log") + "\"")
            { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Paths.Update });
        }

        /// <summary>Called when the service starts. Returns true right after an update.</summary>
        public static bool AfterStart()
        {
            try
            {
                if (!File.Exists(Marker)) return false;
                var from = File.ReadAllText(Marker).Trim();
                File.Delete(Marker);
                if (from == Util.Version) return false;      // the installer did not replace the files
                Util.Log("update: " + from + " -> " + Util.Version);
                LaunchTrayInUserSessions();
                return true;
            }
            catch (Exception ex) { Util.Log("after update: " + ex.Message); return false; }
        }

        // ---------- start the tray app in each active user session (the service runs in session 0) ----------
        static void LaunchTrayInUserSessions()
        {
            var exe = Process.GetCurrentProcess().MainModule.FileName;
            IntPtr list = IntPtr.Zero;
            try
            {
                int count;
                if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out list, out count)) return;
                int size = Marshal.SizeOf(typeof(WTS_SESSION_INFO));
                for (int i = 0; i < count; i++)
                {
                    var si = (WTS_SESSION_INFO)Marshal.PtrToStructure(new IntPtr(list.ToInt64() + i * size), typeof(WTS_SESSION_INFO));
                    if (si.State != 0 /* WTSActive */) continue;
                    try { StartAsUser(si.SessionID, exe); } catch (Exception ex) { Util.Log("tray relaunch: " + ex.Message); }
                }
            }
            finally { if (list != IntPtr.Zero) WTSFreeMemory(list); }
        }

        static void StartAsUser(int session, string exe)
        {
            IntPtr token;
            if (!WTSQueryUserToken(session, out token)) return;
            IntPtr dup = IntPtr.Zero, env = IntPtr.Zero;
            try
            {
                if (!DuplicateTokenEx(token, 0x02000000, IntPtr.Zero, 2, 1, out dup)) return;
                CreateEnvironmentBlock(out env, dup, false);
                var si = new STARTUPINFO { cb = Marshal.SizeOf(typeof(STARTUPINFO)), lpDesktop = @"winsta0\default" };
                PROCESS_INFORMATION pi;
                if (CreateProcessAsUser(dup, null, "\"" + exe + "\"", IntPtr.Zero, IntPtr.Zero, false, 0x00000400, env, Path.GetDirectoryName(exe), ref si, out pi))
                { CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
            }
            finally
            {
                if (env != IntPtr.Zero) DestroyEnvironmentBlock(env);
                if (dup != IntPtr.Zero) CloseHandle(dup);
                CloseHandle(token);
            }
        }

        [StructLayout(LayoutKind.Sequential)] struct WTS_SESSION_INFO { public int SessionID; [MarshalAs(UnmanagedType.LPStr)] public string pWinStationName; public int State; }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct STARTUPINFO
        {
            public int cb; public string lpReserved; public string lpDesktop; public string lpTitle;
            public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
            public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
        }
        [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }

        [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSEnumerateSessions(IntPtr hServer, int reserved, int version, out IntPtr ppSessionInfo, out int count);
        [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr p);
        [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSQueryUserToken(int sessionId, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool DuplicateTokenEx(IntPtr tok, int access, IntPtr attrs, int impLevel, int tokenType, out IntPtr newTok);
        [DllImport("userenv.dll", SetLastError = true)] static extern bool CreateEnvironmentBlock(out IntPtr env, IntPtr token, bool inherit);
        [DllImport("userenv.dll", SetLastError = true)] static extern bool DestroyEnvironmentBlock(IntPtr env);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool CreateProcessAsUser(IntPtr token, string app, string cmd, IntPtr pa, IntPtr ta, bool inherit, int flags, IntPtr env, string dir, ref STARTUPINFO si, out PROCESS_INFORMATION pi);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    }
}
