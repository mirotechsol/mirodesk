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
