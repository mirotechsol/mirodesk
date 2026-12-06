using System;
using System.Linq;
using System.ServiceProcess;
using System.Threading;
using System.Windows.Forms;

namespace MiroDesk
{
    static class Program
    {
        [STAThread]
        static int Main(string[] args)
        {
            var a = args.Select(x => x.ToLowerInvariant()).ToArray();
            // Windows service (created by the installer:  MiroDesk.exe --service)
            if (a.Contains("--service")) { ServiceBase.Run(new AgentService()); return 0; }
            // debug: run the agent loop in the foreground
            if (a.Contains("--console"))
            {
                var stop = new ManualResetEvent(false);
                Console.CancelKeyPress += (s, e) => { e.Cancel = true; stop.Set(); };
                new Engine(stop).Run();
                return 0;
            }
            // installer helper:  MiroDesk.exe --label-file <path>   (UTF-8 file with the computer name typed in the installer)
            var li = Array.IndexOf(a, "--label-file");
            if (li >= 0 && args.Length > li + 1)
            {
                Paths.Ensure();
                try
                {
                    var name = System.IO.File.ReadAllText(args[li + 1], System.Text.Encoding.UTF8).Trim().Trim('\uFEFF');
                    try { System.IO.File.Delete(args[li + 1]); } catch { }
                    if (name.Length > 60) name = name.Substring(0, 60);
                    var cfg = AgentConfig.Load();
                    if (name.Length > 0 && name != cfg.Label) { cfg.Label = name; cfg.LabelPending = true; cfg.Save(); }
                }
                catch (Exception e) { Util.Log("label: " + e.Message); }
                if (Array.IndexOf(a, "--configure") < 0) return 0;
            }
            // uninstaller safety net:  MiroDesk.exe --cleanup  – puts DNS, firewall and browser settings back.
            // Only while the service is stopped (after an approved uninstall); a running protected service keeps its policy.
            if (a.Contains("--cleanup"))
            {
                try { using (var sc = new ServiceController("MiroDesk")) if (sc.Status != ServiceControllerStatus.Stopped) return 1; } catch { }
                Enforcer.Cleanup();
                return 0;
            }
            // uninstaller / manual upgrade:  MiroDesk.exe --gate uninstall|upgrade [code]
            var gi = Array.IndexOf(a, "--gate");
            if (gi >= 0 && args.Length > gi + 1) return Gate.Ask(a[gi + 1], args.Length > gi + 2 ? args[gi + 2] : "");
            // installer helper:  MiroDesk.exe --configure <install code> <server url>
            var ci = Array.IndexOf(a, "--configure");
            if (ci >= 0 && args.Length > ci + 2)
            {
                Paths.Ensure();
                var cfg = AgentConfig.Load();
                var code = args[ci + 1].Trim();
                if (code != cfg.Code) { cfg.Code = code; cfg.Token = ""; }
                cfg.Server = args[ci + 2].Trim().TrimEnd('/');
                cfg.Save();
                return cfg.Valid ? 0 : 2;
            }
            // tray + watermark – one per user session
            using (var mutex = new Mutex(true, @"Local\MiroDeskTray", out bool first))
            {
                if (!first) return 0;
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.Run(new TrayContext());
            }
            return 0;
        }
    }
}
