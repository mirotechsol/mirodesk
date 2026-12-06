using System;
using System.Collections.Generic;
using System.IO;
using System.ServiceProcess;
using System.Threading;

namespace MiroDesk
{
    public class AgentService : ServiceBase
    {
        readonly ManualResetEvent stop = new ManualResetEvent(false);
        Thread worker;
        public AgentService() { ServiceName = "MiroDesk"; CanStop = true; CanShutdown = true; }
        protected override void OnStart(string[] args) { worker = new Thread(() => new Engine(stop).Run()) { IsBackground = true }; worker.Start(); }
        protected override void OnStop() { stop.Set(); if (worker != null) worker.Join(10000); }
        protected override void OnShutdown() { OnStop(); }
    }

    /// <summary>The agent loop: enroll once, then a heartbeat every poll_seconds (status, metrics, volumes, remote ID),
    /// a full hardware + software inventory every inventory_hours, and the commands queued in the panel.</summary>
    public class Engine
    {
        readonly ManualResetEvent stop;
        AgentConfig cfg;
        AgentState state;
        int pollSeconds = 300, inventoryHours = 6;
        bool inventoryNow = true;
        string pendingRdPassword;                       // set locally, not yet confirmed by the cloud
        readonly List<Dictionary<string, object>> results = new List<Dictionary<string, object>>();

        public Engine(ManualResetEvent stop) { this.stop = stop; }

        public void Run()
        {
            Paths.Ensure();
            Util.Log("MiroDesk agent " + Util.Version + " started");
            state = AgentState.Load();
            state.Version = Util.Version;
            while (!stop.WaitOne(0))
            {
                try { Tick(); }
                catch (CloudException e)
                {
                    state.CloudOk = false; state.Error = e.Message;
                    if (e.Status == 403) state.Revoked = true;
                    if (e.Status == 401 && cfg != null && AgentConfig.IsCode(cfg.Code)) { cfg.Token = ""; cfg.Save(); }   // re-enroll with the install code
                    Util.Log("cloud: " + e.Status + " " + e.Message);
                }
                catch (Exception e) { state.CloudOk = false; state.Error = e.Message; Util.Log("error: " + e); }
                try { state.Save(); } catch { }
                // a new remote password or a requested inventory goes up right away, not at the next heartbeat
                var soon = state.CloudOk && (pendingRdPassword != null || inventoryNow);
                stop.WaitOne(TimeSpan.FromSeconds(soon ? 5 : state.CloudOk ? pollSeconds : Math.Min(pollSeconds, 120)));
            }
        }

        void Tick()
        {
            cfg = AgentConfig.Load();
            if (!cfg.Valid) { state.Error = "התוכנה עדיין לא הוגדרה (חסר קוד התקנה)"; return; }
            if (string.IsNullOrEmpty(cfg.Guid)) { cfg.Guid = Guid.NewGuid().ToString(); cfg.Save(); }
            if (string.IsNullOrEmpty(cfg.Token)) Enroll();

            var due = inventoryNow || Util.Now() - state.LastInventory > inventoryHours * 3600;
            var body = new Dictionary<string, object>
            {
                { "version", Util.Version },
                { "system", Inventory.SystemInfo() },
                { "metrics", Inventory.Metrics() },
                { "volumes", Inventory.Volumes() },
                { "av", Inventory.Antivirus() },
                { "pending_reboot", Inventory.PendingReboot() },
                { "rd", RemoteInfo() },
            };
            if (results.Count > 0) body["results"] = results.ToArray();
            if (due) { body["hardware"] = Inventory.Hardware(); body["software"] = Inventory.Software(); }

            Dictionary<string, object> r;
            using (var c = new Cloud(cfg)) r = c.Post("api/agent/report", body);
            results.Clear();
            pendingRdPassword = null;
            if (due) { state.LastInventory = Util.Now(); inventoryNow = false; }
            state.CloudOk = true; state.Revoked = false; state.Error = ""; state.LastContact = Util.Now();
            pollSeconds = Math.Max(60, Json.Int(r, "poll_seconds", 300));
            inventoryHours = Math.Max(1, Json.Int(r, "inventory_hours", 6));
            if (Json.Bool(r, "need_inventory")) inventoryNow = true;

            var rd = Json.Sub(r, "rd");
            if (rd != null) RustDeskHost.ApplyServer(Json.Str(rd, "server"), Json.Str(rd, "key"));
            SaveWatermark(Json.Sub(r, "watermark"));
            object cmds;
            if (r.TryGetValue("commands", out cmds) && cmds is System.Collections.ArrayList)
                foreach (var o in (System.Collections.ArrayList)cmds) Execute(o as Dictionary<string, object>);
        }

        void Enroll()
        {
            using (var c = new Cloud(cfg))
            {
                var r = c.Post("api/agent/enroll", new Dictionary<string, object> { { "code", cfg.Code }, { "guid", cfg.Guid }, { "hostname", Environment.MachineName } });
                cfg.Token = Json.Str(r, "token");
                cfg.Save();
                state.Customer = Json.Str(r, "customer");
                Util.Log("enrolled for " + state.Customer);
            }
            inventoryNow = true;
            pendingRdPassword = null;
            RotatePassword();       // every enrolment gets a fresh permanent password
        }

        Dictionary<string, object> RemoteInfo()
        {
            var d = new Dictionary<string, object>();
            if (!RustDeskHost.Present) return d;
            var id = RustDeskHost.GetId();
            if (!string.IsNullOrEmpty(id)) { d["id"] = id; state.RdId = id; }
            var v = RustDeskHost.GetVersion();
            if (v != null) d["version"] = v;
            if (pendingRdPassword != null) d["password"] = pendingRdPassword;
            return d;
        }

        void RotatePassword()
        {
            if (!RustDeskHost.Present) return;
            var pw = Util.RandomPassword(12);
            if (RustDeskHost.SetPassword(pw)) pendingRdPassword = pw;
            else Util.Log("could not set the remote-control password");
        }

        void Execute(Dictionary<string, object> c)
        {
            if (c == null) return;
            var id = Json.Int(c, "id", 0);
            var kind = Json.Str(c, "kind");
            var ok = true; var res = "ok";
            try
            {
                switch (kind)
                {
                    case "inventory": inventoryNow = true; break;
                    case "rd_rotate": RotatePassword(); ok = pendingRdPassword != null; break;
                    case "message":
                        var p = Json.Sub(c, "payload");
                        File.WriteAllText(Path.Combine(Paths.Inbox, id + ".json"), Json.Write(new Dictionary<string, object> { { "text", Json.Str(p, "text") }, { "ts", Util.Now() } }));
                        break;
                    default: ok = false; res = "unknown command"; break;
                }
            }
            catch (Exception e) { ok = false; res = e.Message; }
            results.Add(new Dictionary<string, object> { { "id", id }, { "ok", ok }, { "result", res } });
        }

        void SaveWatermark(Dictionary<string, object> w)
        {
            if (w == null) return;
            var wm = new WatermarkConfig
            {
                enabled = Json.Bool(w, "enabled"), company = Json.Str(w, "company"), phone = Json.Str(w, "phone"), line = Json.Str(w, "line"),
                customer = Json.Str(w, "customer"), position = Json.Str(w, "position"), opacity = Json.Int(w, "opacity", 35), logo_ver = Json.Int(w, "logo_ver", 0),
            };
            state.Customer = wm.customer;
            var old = WatermarkConfig.Load();
            var url = Json.Str(w, "logo_url");
            if (!string.IsNullOrEmpty(url) && (old == null || old.logo_ver != wm.logo_ver || !File.Exists(Paths.Logo)))
            {
                try { using (var c = new Cloud(cfg)) { var b = c.GetBytes(url); if (b != null && b.Length > 0) File.WriteAllBytes(Paths.Logo, b); } }
                catch (Exception e) { Util.Log("logo: " + e.Message); }
            }
            if (string.IsNullOrEmpty(url) && File.Exists(Paths.Logo)) { try { File.Delete(Paths.Logo); } catch { } }
            if (old == null || old.Key() != wm.Key()) Util.WriteAtomic(Paths.Watermark, Json.Write(wm));
        }
    }
}
