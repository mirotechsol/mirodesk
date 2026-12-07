using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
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
        protected override void OnStop()
        {
            stop.Set();
            if (worker != null) worker.Join(10000);
            // unprotected PC: put the network back as it was. Protected PC: only SYSTEM can stop us (update, shutdown) – keep the lock.
            try { if (!PolicyState.Load().ServiceProtected && !Gate.Uninstalling) Enforcer.Cleanup(); else if (Enforcer.Proxy != null) Enforcer.Proxy.Dispose(); } catch { }
        }
        protected override void OnShutdown() { OnStop(); }
    }

    /// <summary>The agent loop: enroll once, then a heartbeat every poll_seconds (status, metrics, volumes, remote ID),
    /// a full hardware + software inventory every inventory_hours, and the commands queued in the panel.</summary>
    public class Engine
    {
        readonly ManualResetEvent stop;
        readonly AutoResetEvent wake = new AutoResetEvent(false);   // the console changed something → report now
        long serverNow;                                 // server time of the last report (for /api/agent/wait)
        AgentConfig cfg;
        AgentState state;
        int pollSeconds = 300, inventoryHours = 6;
        bool inventoryNow = true;
        string pendingRdPassword;                       // set locally, not yet confirmed by the cloud
        bool updateNow;                                 // "update" command from the console
        PolicyConfig policy;
        string rdServer = "";
        readonly List<Dictionary<string, object>> results = new List<Dictionary<string, object>>();

        public Engine(ManualResetEvent stop) { this.stop = stop; }

        public void Run()
        {
            Paths.Ensure();
            Util.Log("MiroDesk agent " + Util.Version + " started");
            state = AgentState.Load();
            state.Version = Util.Version;
            if (Updater.AfterStart()) state.UpdateStatus = "עודכן לגרסה " + Util.Version;
            // the policy applies from boot, before the cloud answers (DNS may already point at our resolver)
            policy = PolicyConfig.Load();
            if (policy != null) { try { Enforcer.Apply(policy, state); } catch (Exception e) { Util.Log("policy at start: " + e.Message); } }
            Gate.OnUninstall = how => { try { using (var c = new Cloud(AgentConfig.Load(), 15)) c.Post("api/agent/event", new Dictionary<string, object> { { "type", "uninstall" }, { "how", how } }); } catch { } };
            RansomGuard.OnDetect = (what, killed) =>
            {
                Enforcer.Isolate(what);
                try { if (policy != null) Enforcer.Apply(policy, state); state.Save(); } catch (Exception e) { Util.Log("isolate: " + e.Message); }
                try { using (var c = new Cloud(AgentConfig.Load(), 20)) c.Post("api/agent/event", new Dictionary<string, object> { { "type", "ransomware" }, { "what", what }, { "killed", killed ?? new string[0] } }); }
                catch (Exception e) { Util.Log("ransomware event: " + e.Message); }
            };
            new Thread(() => Gate.Loop(stop)) { IsBackground = true, Name = "gate" }.Start();
            new Thread(WaitLoop) { IsBackground = true, Name = "wait" }.Start();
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
                WaitHandle.WaitAny(new WaitHandle[] { stop, wake }, TimeSpan.FromSeconds(soon ? 5 : state.CloudOk ? pollSeconds : Math.Min(pollSeconds, 120)));
            }
        }

        void Tick()
        {
            cfg = AgentConfig.Load();
            if (!cfg.Valid) { state.Error = "התוכנה עדיין לא הוגדרה (חסר קוד התקנה)"; return; }
            if (string.IsNullOrEmpty(cfg.Guid)) { cfg.Guid = Guid.NewGuid().ToString(); cfg.Save(); }
            if (string.IsNullOrEmpty(cfg.Token)) Enroll();

            // no remote-control component yet: install RustDesk (at most every 6 hours), then give it a password
            // the Mirotech build of RustDesk (replaces a stock RustDesk we installed); stock RustDesk only if that fails
            if (RustDeskHost.Branded == null && Util.Now() - state.RdInstallTry > 6 * 3600)
            {
                state.RdInstallTry = Util.Now(); state.Save();
                if (RustDeskHost.EnsureBranded(rdServer) || (!RustDeskHost.Present && RustDeskHost.EnsureInstalled())) { state.RdId = ""; RotatePassword(); }
            }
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
            if (cfg.LabelPending && !string.IsNullOrEmpty(cfg.Label)) body["label"] = cfg.Label;
            if (policy != null) body["policy_status"] = Enforcer.Status(state);
            if (Enforcer.Proxy != null) { var bl = Enforcer.Proxy.TakeBlocked(); if (bl.Count > 0) body["blocked"] = bl; }
            if (results.Count > 0) body["results"] = results.ToArray();
            if (due) { body["hardware"] = Inventory.Hardware(); body["software"] = Inventory.Software(); }

            Dictionary<string, object> r;
            using (var c = new Cloud(cfg)) r = c.Post("api/agent/report", body);
            results.Clear();
            pendingRdPassword = null;
            if (cfg.LabelPending) { cfg.LabelPending = false; cfg.Save(); }
            if (due) { state.LastInventory = Util.Now(); inventoryNow = false; }
            state.CloudOk = true; state.Revoked = false; state.Error = ""; state.LastContact = Util.Now();
            pollSeconds = Math.Max(60, Json.Int(r, "poll_seconds", 300));
            var sn = Json.Int(r, "now", 0);
            if (sn > 0) Interlocked.Exchange(ref serverNow, sn);
            state.Label = Json.Str(r, "label");
            var ru = Json.Str(r, "report_url");
            if (ru.StartsWith("https://") || ru.StartsWith("http://")) state.ReportUrl = ru;
            state.SupportPhone = Json.Str(Json.Sub(r, "support"), "phone");
            var hl = Json.Sub(r, "health");
            if (hl != null)
            {
                state.Health = Json.Int(hl, "score", -1); state.HealthLevel = Json.Str(hl, "level");
                object why; state.HealthWhy = hl.TryGetValue("reasons", out why) && why is System.Collections.ArrayList ? ((System.Collections.ArrayList)why).Cast<object>().Select(Convert.ToString).Take(4).ToArray() : new string[0];
            }
            inventoryHours = Math.Max(1, Json.Int(r, "inventory_hours", 6));
            if (Json.Bool(r, "need_inventory")) inventoryNow = true;

            var rd = Json.Sub(r, "rd");
            if (rd != null)
            {
                var first = rdServer == "";
                rdServer = Json.Str(rd, "server");
                if (first) try { RustDeskHost.RemoveStockIfOurs(rdServer); } catch { }
                RustDeskHost.ApplyServer(rdServer, Json.Str(rd, "key"));
            }
            SaveWatermark(Json.Sub(r, "watermark"));
            ApplyPolicy(PolicyConfig.From(Json.Sub(r, "policy")));
            object cmds;
            if (r.TryGetValue("commands", out cmds) && cmds is System.Collections.ArrayList)
                foreach (var o in (System.Collections.ArrayList)cmds) Execute(o as Dictionary<string, object>);
            UpdateTick(Json.Sub(r, "update"));
        }

        /// <summary>
        /// Instant changes from the console (internet lock on/off, filter, blocked sites, commands): one request stays open
        /// at the server (~50 s) and returns as soon as something changes for this computer; then the main loop reports now.
        /// </summary>
        void WaitLoop()
        {
            while (!stop.WaitOne(0))
            {
                int pause = 0;
                try
                {
                    var c0 = AgentConfig.Load();
                    var since = Interlocked.Read(ref serverNow);
                    if (!c0.Valid || string.IsNullOrEmpty(c0.Token) || since == 0 || state == null || !state.CloudOk) pause = 15;
                    else
                    {
                        Dictionary<string, object> r;
                        using (var c = new Cloud(c0, 75)) r = c.Post("api/agent/wait", new Dictionary<string, object> { { "since", since - 1 } });
                        if (Json.Bool(r, "wake")) { wake.Set(); pause = 3; }
                    }
                }
                catch (CloudException e) { pause = e.Status == 404 ? 600 : 30; }   // 404: console not updated yet
                catch { pause = 30; }
                if (pause > 0) stop.WaitOne(TimeSpan.FromSeconds(pause));
            }
        }

        void ApplyPolicy(PolicyConfig p)
        {
            if (p == null || Gate.Uninstalling) return;
            if (policy == null || policy.Key() != p.Key() || policy.secret != p.secret || !File.Exists(Paths.Policy)) { p.Save(); Util.Log("policy: " + p.filter + " / lock " + p.@lock + " / protect " + p.protect); }
            policy = p;
            Enforcer.Apply(p, state);
        }

        /// <summary>Auto-update like OmniPrint: at night (00:00–05:00), or any time once a version is 3 days old, or right away from the console.</summary>
        void UpdateTick(Dictionary<string, object> up)
        {
            if (up == null || Gate.Uninstalling) return;
            var v = Json.Str(up, "version");
            if (v != state.LatestVersion) { state.LatestVersion = v; state.LatestSeenAt = Util.Now(); }
            if (!Updater.IsNewer(v)) { updateNow = false; return; }
            var now = Util.Now();
            var auto = Json.Bool(up, "auto") && now - state.LastUpdateTry > 20 * 3600 && (DateTime.Now.Hour < 5 || now - state.LatestSeenAt > 3 * 86400);
            if (!updateNow && !auto) return;
            updateNow = false;
            state.LastUpdateTry = now;
            try { state.UpdateStatus = "מתעדכן לגרסה " + v; state.Save(); Updater.Start(cfg, Json.Str(up, "url"), Json.Str(up, "sha256"), v); }
            catch (Exception e) { state.UpdateStatus = "העדכון נכשל: " + e.Message; Util.Log("update: " + e.Message); }
        }

        void Enroll()
        {
            using (var c = new Cloud(cfg))
            {
                var r = c.Post("api/agent/enroll", new Dictionary<string, object> { { "code", cfg.Code }, { "guid", cfg.Guid }, { "hostname", Environment.MachineName }, { "label", cfg.Label ?? "" } });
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
                    case "update": updateNow = true; res = Updater.IsNewer(state.LatestVersion) ? "updating" : "up to date"; break;
                    case "release_isolation":
                        Enforcer.Release();
                        if (policy != null) Enforcer.Apply(policy, state);
                        res = "released"; break;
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
