using System;
using System.Collections.Generic;
using System.IO;
using System.ServiceProcess;
using System.Threading;

namespace MiroDesk
{
    /// <summary>
    /// The only way to lift the uninstall protection: the uninstaller (or a manual upgrade) runs as an administrator, which
    /// the protected service does not trust, so it drops a request into ProgramData\MiroDesk\gate and the SYSTEM service
    /// answers. The request passes when the console allows removal (protection off, or "allow removal" for N minutes) or
    /// carries a valid one-time code shown in the console.
    /// </summary>
    public static class Gate
    {
        public static volatile bool Uninstalling;          // approved uninstall: stop enforcing anything
        static long unprotectedUntil;                      // approved manual upgrade: service may be stopped for a while
        public static bool Unprotected { get { return Util.Now() < Interlocked.Read(ref unprotectedUntil); } }
        public static Action<string> OnUninstall;          // tells the cloud (how = "code" | "console")

        public static void Loop(ManualResetEvent stop)
        {
            while (!stop.WaitOne(1000))
            {
                try
                {
                    foreach (var f in Directory.GetFiles(Paths.Gate, "request-*.json"))
                    {
                        try { Handle(f); } catch (Exception e) { Util.Log("gate: " + e.Message); }
                        try { File.Delete(f); } catch { }
                    }
                }
                catch { }
            }
        }

        static void Handle(string file)
        {
            var req = Json.Obj(File.ReadAllText(file));
            var nonce = Json.Str(req, "nonce");
            if (nonce.Length < 8 || nonce.Length > 64 || nonce.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0) return;
            var kind = Json.Str(req, "kind");
            var p = PolicyConfig.Load();
            var free = p == null || !p.protect || p.allow_uninstall;
            var ok = free || p.CodeOk(Json.Str(req, "code"));
            var reply = new Dictionary<string, object> { { "ok", ok } };
            if (!ok) reply["error"] = string.IsNullOrEmpty(Json.Str(req, "code")) ? "need_code" : "bad_code";
            else if (kind == "uninstall")
            {
                Uninstalling = true;
                Enforcer.Cleanup();
                try { if (OnUninstall != null) OnUninstall(free ? "console" : "code"); } catch { }
                Util.Log("gate: uninstall approved (" + (free ? "console" : "code") + ")");
            }
            else if (kind == "upgrade")
            {
                Interlocked.Exchange(ref unprotectedUntil, Util.Now() + 900);
                Enforcer.Unprotect();
                Util.Log("gate: manual upgrade approved");
            }
            Util.WriteAtomic(Path.Combine(Paths.Gate, "reply-" + nonce + ".json"), Json.Write(reply));
        }

        /// <summary>Client side (uninstaller / installer, as administrator):  MiroDesk.exe --gate uninstall|upgrade [code]
        /// Exit 0 = go ahead, 1 = refused (code needed or wrong), 2 = the service did not answer.</summary>
        public static int Ask(string kind, string code)
        {
            try
            {
                using (var sc = new ServiceController("MiroDesk"))
                    if (sc.Status != ServiceControllerStatus.Running) return 0;      // nothing running that could enforce anything
            }
            catch { return 0; }                                                    // not installed
            Directory.CreateDirectory(Paths.Gate);
            var nonce = Guid.NewGuid().ToString("N");
            var reply = Path.Combine(Paths.Gate, "reply-" + nonce + ".json");
            File.WriteAllText(Path.Combine(Paths.Gate, "request-" + nonce + ".json"), Json.Write(new Dictionary<string, object> { { "kind", kind }, { "code", code ?? "" }, { "nonce", nonce } }));
            for (int i = 0; i < 100; i++)
            {
                Thread.Sleep(250);
                if (!File.Exists(reply)) continue;
                Thread.Sleep(100);
                var r = Json.Obj(File.ReadAllText(reply));
                try { File.Delete(reply); } catch { }
                Console.WriteLine(Json.Str(r, "error"));
                return Json.Bool(r, "ok") ? 0 : 1;
            }
            return 2;
        }
    }
}
