using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Security.Cryptography;

namespace MiroDesk
{
    /// <summary>
    /// Anti-ransomware (runs in the SYSTEM service):
    ///  • decoy files ("canaries", hidden + system) in every user's Desktop / Documents / Pictures; ransomware walks all
    ///    files and touches them, people never see them;
    ///  • a burst of renames to new extensions in those folders (typical of encryption) also counts;
    ///  • on a hit: the processes that are writing the most from user-writable places are killed, the computer is cut off
    ///    the network (only MiroDesk and remote control stay connected, local network too), and the console gets an alert
    ///    with a push. The isolation stays until the console releases it.
    /// </summary>
    public static class RansomGuard
    {
        public static Action<string, string[]> OnDetect;   // (what happened, killed processes) → report to the cloud
        static readonly List<FileSystemWatcher> watchers = new List<FileSystemWatcher>();
        static readonly object gate = new object();
        static readonly Queue<DateTime> renames = new Queue<DateTime>();
        static DateTime lastHit = DateTime.MinValue;
        static string activeKey = "";
        static readonly string[] Names = { "!!!_MiroDesk_guard.docx", "~zz_MiroDesk_guard.xlsx" };
        static readonly string[] Folders = { "Desktop", "Documents", "Pictures", @"OneDrive\Desktop", @"OneDrive\Documents", @"OneDrive\Pictures" };
        const int BurstCount = 25, BurstSeconds = 20;

        public static bool Running { get { lock (gate) return watchers.Count > 0; } }

        /// <summary>Called on every policy apply; cheap when nothing changed.</summary>
        public static void Apply(bool on)
        {
            lock (gate)
            {
                var dirs = on ? UserFolders().ToList() : new List<string>();
                var key = string.Join("|", dirs);
                if (key == activeKey && (on == watchers.Count > 0)) { if (on) foreach (var d in dirs.Where(x => !IsCloud(x))) EnsureCanaries(d); return; }
                var wasOn = watchers.Count > 0;
                Stop();
                activeKey = key;
                if (!on) { if (wasOn) { RemoveCanaries(); Util.Log("ransomware guard off"); } return; }
                foreach (var d in dirs)
                {
                    try
                    {
                        if (!IsCloud(d)) EnsureCanaries(d);
                        var w = new FileSystemWatcher(d) { IncludeSubdirectories = true, InternalBufferSize = 64 * 1024, NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size };
                        w.Changed += (s, e) => { if (IsCanary(e.FullPath)) Hit("קובץ פיתיון שונה: " + e.FullPath); };
                        w.Deleted += (s, e) => { if (IsCanary(e.FullPath)) Hit("קובץ פיתיון נמחק: " + e.FullPath); };
                        w.Renamed += (s, e) => OnRename(e);
                        w.Error += (s, e) => Util.Log("ransomware guard: watcher " + d + ": " + e.GetException().Message);
                        w.EnableRaisingEvents = true;
                        watchers.Add(w);
                    }
                    catch (Exception e) { Util.Log("ransomware guard: " + d + ": " + e.Message); }
                }
                Util.Log("ransomware guard on: " + watchers.Count + " folders");
            }
        }

        public static void Stop()
        {
            lock (gate) { foreach (var w in watchers) { try { w.EnableRaisingEvents = false; w.Dispose(); } catch { } } watchers.Clear(); activeKey = ""; }
        }

        /// <summary>Approved uninstall / guard off: take the decoy files away (watchers must be stopped first).</summary>
        public static void RemoveCanaries()
        {
            foreach (var d in UserFolders())
                foreach (var n in Names)
                {
                    var f = Path.Combine(d, n);
                    try { if (File.Exists(f)) { File.SetAttributes(f, FileAttributes.Normal); File.Delete(f); } } catch { }
                }
        }

        static IEnumerable<string> UserFolders()
        {
            var users = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\", "Users");
            IEnumerable<string> profiles;
            try { profiles = Directory.GetDirectories(users); } catch { yield break; }
            foreach (var p in profiles)
            {
                var n = Path.GetFileName(p);
                if (n.Equals("Default", StringComparison.OrdinalIgnoreCase) || n.Equals("Default User", StringComparison.OrdinalIgnoreCase) || n.Equals("All Users", StringComparison.OrdinalIgnoreCase)) continue;
                foreach (var f in Folders)
                {
                    var d = Path.Combine(p, f);
                    if (Directory.Exists(d) && (File.GetAttributes(d) & FileAttributes.ReparsePoint) == 0) yield return d;
                }
            }
        }

        // no decoys inside OneDrive (sync could touch them and cause a false alarm); renames there still count
        static bool IsCloud(string dir) { return dir.IndexOf(@"\OneDrive", StringComparison.OrdinalIgnoreCase) >= 0; }
        static bool IsCanary(string path) { var n = Path.GetFileName(path); return Names.Any(x => x.Equals(n, StringComparison.OrdinalIgnoreCase)); }

        static void EnsureCanaries(string dir)
        {
            foreach (var n in Names)
            {
                var f = Path.Combine(dir, n);
                if (File.Exists(f)) continue;
                try
                {
                    var b = new byte[24 * 1024];
                    using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(b);
                    b[0] = 0x50; b[1] = 0x4B; b[2] = 0x03; b[3] = 0x04;       // looks like an Office (zip) file
                    File.WriteAllBytes(f, b);
                    File.SetAttributes(f, FileAttributes.Hidden | FileAttributes.System);
                }
                catch (Exception e) { Util.Log("ransomware guard: canary " + f + ": " + e.Message); }
            }
        }

        static readonly HashSet<string> CommonExt = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        { ".tmp", ".crdownload", ".part", ".partial", ".download", ".bak", ".old", ".lnk", ".~tmp", "" };
        static void OnRename(RenamedEventArgs e)
        {
            if (IsCanary(e.OldFullPath)) { Hit("קובץ פיתיון שונה שם: " + e.OldFullPath + " → " + Path.GetFileName(e.FullPath)); return; }
            var oe = Path.GetExtension(e.OldFullPath); var ne = Path.GetExtension(e.FullPath);
            if (string.Equals(oe, ne, StringComparison.OrdinalIgnoreCase) || CommonExt.Contains(ne) || CommonExt.Contains(oe)) return;
            lock (renames)
            {
                var now = DateTime.UtcNow;
                renames.Enqueue(now);
                while (renames.Count > 0 && (now - renames.Peek()).TotalSeconds > BurstSeconds) renames.Dequeue();
                if (renames.Count >= BurstCount) { renames.Clear(); Hit("הצפנה חשודה: " + BurstCount + " קבצים קיבלו סיומת חדשה תוך " + BurstSeconds + " שניות (למשל " + Path.GetFileName(e.FullPath) + ")"); }
            }
        }

        static void Hit(string what)
        {
            lock (gate)
            {
                if ((DateTime.UtcNow - lastHit).TotalMinutes < 2) return;
                lastHit = DateTime.UtcNow;
            }
            Util.Log("RANSOMWARE: " + what);
            string[] killed = new string[0];
            try { killed = KillWriters(); } catch (Exception e) { Util.Log("ransomware guard: kill: " + e.Message); }
            try { if (OnDetect != null) OnDetect(what, killed); } catch (Exception e) { Util.Log("ransomware guard: report: " + e.Message); }
        }

        /// <summary>Kills the processes that wrote the most in the last second from places users can write to.</summary>
        static string[] KillWriters()
        {
            var a = Snapshot();
            System.Threading.Thread.Sleep(1500);
            var b = Snapshot();
            var me = Process.GetCurrentProcess().Id;
            var safeRoots = new[] { Environment.GetFolderPath(Environment.SpecialFolder.Windows), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), Paths.AppDir }.Where(x => !string.IsNullOrEmpty(x)).ToArray();
            var killed = new List<string>();
            var suspects = b.Where(p => p.Key != me && p.Key > 4 && a.ContainsKey(p.Key))
                .Select(p => new { Pid = p.Key, Exe = p.Value.Item1, Delta = p.Value.Item2 - a[p.Key].Item2 })
                .Where(x => x.Delta > 2 * 1024 * 1024 && !string.IsNullOrEmpty(x.Exe) && !safeRoots.Any(r => x.Exe.StartsWith(r, StringComparison.OrdinalIgnoreCase)))
                .OrderByDescending(x => x.Delta).Take(3).ToList();
            foreach (var s in suspects)
            {
                try
                {
                    string o;
                    Util.Run(Util.Sys("taskkill.exe"), "/F /T /PID " + s.Pid, out o);
                    killed.Add(Path.GetFileName(s.Exe) + " (" + s.Exe + ")");
                    Util.Log("ransomware guard: killed " + s.Exe + " pid " + s.Pid + ", wrote " + (s.Delta / 1048576) + "MB/1.5s");
                }
                catch (Exception e) { Util.Log("ransomware guard: could not kill " + s.Exe + ": " + e.Message); }
            }
            return killed.ToArray();
        }

        static Dictionary<int, Tuple<string, long>> Snapshot()
        {
            var d = new Dictionary<int, Tuple<string, long>>();
            using (var s = new ManagementObjectSearcher("SELECT ProcessId, ExecutablePath, WriteTransferCount FROM Win32_Process"))
                foreach (ManagementObject o in s.Get())
                    try { d[Convert.ToInt32(o["ProcessId"])] = Tuple.Create(Convert.ToString(o["ExecutablePath"]), Convert.ToInt64(o["WriteTransferCount"] ?? 0L)); } catch { }
            return d;
        }
    }
}
