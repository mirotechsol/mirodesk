using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Windows.Forms;
using Microsoft.Win32;

namespace MiroDesk
{
    /// <summary>Runs in every user session (HKLM\...\Run): tray icon, desktop watermark, and messages sent from the panel.</summary>
    public class TrayContext : ApplicationContext
    {
        readonly NotifyIcon icon;
        readonly Timer timer;
        readonly List<WatermarkWindow> windows = new List<WatermarkWindow>();
        string wmKey = "";
        readonly ToolStripMenuItem statusItem, idItem, netItem;
        string lastLock = "off";
        bool lastIsolated;

        public TrayContext()
        {
            statusItem = new ToolStripMenuItem("…") { Enabled = false };
            idItem = new ToolStripMenuItem("") { Enabled = false };
            netItem = new ToolStripMenuItem("") { Enabled = false, Visible = false };
            var menu = new ContextMenuStrip { RightToLeft = RightToLeft.Yes };
            var callItem = new ToolStripMenuItem("פתיחת קריאת שירות", null, (s, e) => OpenCall()) { Font = new Font(SystemFonts.MenuFont, FontStyle.Bold) };
            menu.Items.Add(callItem);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(statusItem);
            menu.Items.Add(idItem);
            menu.Items.Add(netItem);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("העתקת מזהה התמיכה", null, (s, e) => { var id = AgentState.Load().RdId; if (!string.IsNullOrEmpty(id)) Clipboard.SetText(id); });
            var widgetItem = new ToolStripMenuItem("הצגת ווידג'ט התמיכה על שולחן העבודה") { CheckOnClick = true };
            widgetItem.Click += (s, e) => { WidgetHidden = !widgetItem.Checked; wmKey = ""; Refresh(); };
            menu.Opening += (s, e) => { widgetItem.Checked = !WidgetHidden; callItem.Enabled = !string.IsNullOrEmpty(AgentState.Load().ReportUrl); };
            menu.Items.Add(widgetItem);
            menu.Items.Add("פתיחת חלון התמיכה", null, (s, e) => { var exe = RustDeskHost.Exe; if (exe != null) Process.Start(exe); });
            icon = new NotifyIcon { Icon = MakeIcon(Color.Gray), Visible = true, Text = "MiroDesk", ContextMenuStrip = menu };
            icon.MouseClick += (s, e) => { if (e.Button == MouseButtons.Left) InfoPopup.Toggle(); };
            // Windows 11: show the icon next to the clock by default (not behind the arrow). Explorer creates the
            // NotifyIconSettings entry a few seconds after the icon first appears, so try again a few times.
            var promote = new Timer { Interval = 4000 };
            int tries = 0;
            promote.Tick += (s, e) => { if (Promote() || ++tries >= 15) { promote.Stop(); promote.Dispose(); } };
            promote.Start();
            timer = new Timer { Interval = 5000 };
            timer.Tick += (s, e) => Refresh();
            timer.Start();
            SystemEvents.DisplaySettingsChanged += (s, e) => { wmKey = ""; Refresh(); };
            Refresh();
        }

        void Refresh()
        {
            try
            {
                var st = AgentState.Load();
                var ok = st.CloudOk && Util.Now() - st.LastContact < 1800;
                icon.Icon = MakeIcon(st.Revoked ? Color.Gray : ok ? Color.FromArgb(22, 163, 74) : Color.FromArgb(220, 38, 38));
                var text = st.Revoked ? "המחשב הוסר מהניהול" : ok ? "מחובר לתמיכה" : "לא מחובר" + (string.IsNullOrEmpty(st.Error) ? "" : " – " + st.Error);
                statusItem.Text = text;
                idItem.Text = string.IsNullOrEmpty(st.RdId) ? "מזהה תמיכה: —" : "מזהה תמיכה: " + st.RdId;
                // content filter / internet lock, as set from the console
                var lk = st.Lock ?? "off";
                var iso = !string.IsNullOrEmpty(st.Isolated);
                if (iso != lastIsolated)
                {
                    if (iso) icon.ShowBalloonTip(15000, "MiroDesk – אזהרה", "זוהתה פעילות חשודה של כופרה. המחשב נותק מהרשת כדי להגן על הקבצים. פנו לתמיכה.", ToolTipIcon.Error);
                    lastIsolated = iso; lastLock = lk;
                }
                var net = iso ? "⚠ המחשב מבודד – זוהתה פעילות כופרה" : lk == "full" ? "האינטרנט נעול על ידי מרכז הבקרה" : lk == "allow" ? "גלישה לאתרים מאושרים בלבד" :
                    st.Filter == "family" ? "סינון תוכן: משפחתי" : st.Filter == "strict" ? "סינון תוכן: מחמיר" : st.Filter == "security" ? "סינון: אבטחה" : st.Filter == "custom" ? "חסימת אתרים פעילה" : "";
                netItem.Text = net; netItem.Visible = net != "";
                if (lk != lastLock && !iso)
                {
                    if (lk != "off") icon.ShowBalloonTip(6000, "MiroDesk", lk == "full" ? "הגישה לאינטרנט נחסמה על ידי מרכז הבקרה." : "אפשר לגלוש רק לאתרים שאושרו על ידי מרכז הבקרה.", ToolTipIcon.Info);
                    else if (lastLock != "off") icon.ShowBalloonTip(5000, "MiroDesk", "הגישה לאינטרנט שוחררה.", ToolTipIcon.Info);
                    lastLock = lk;
                }
                icon.Text = ("MiroDesk · " + text).Substring(0, Math.Min(63, ("MiroDesk · " + text).Length));
                ApplyWatermark(st.Revoked ? null : WatermarkConfig.Load(), st);
                if (!st.Revoked) RemoteBanner.Check();
                ShowMessages();
            }
            catch (Exception e) { Util.Log("tray: " + e.Message); }
        }

        void ApplyWatermark(WatermarkConfig wm, AgentState st)
        {
            var key = wm == null || !wm.enabled || WidgetHidden ? "off" : wm.Key() + "|" + st.RdId + "|" + st.Label + "|" + Util.LocalIPv4() + "|" + Screen.AllScreens.Length + "|" + File.GetLastWriteTimeUtc(Paths.Logo).Ticks;
            if (key == wmKey && windows.All(w => w.Healthy)) { foreach (var w in windows) w.Place(); return; }
            wmKey = key;
            Util.Log("tray: watermark " + (key == "off" ? "off" : "on, screens=" + Screen.AllScreens.Length));
            foreach (var w in windows) { w.Close(); w.Dispose(); }
            windows.Clear();
            if (key == "off") return;
            foreach (var s in Screen.AllScreens)
            {
                var w = new WatermarkWindow(s, wm);
                w.Show();
                windows.Add(w);
            }
        }

        void ShowMessages()
        {
            foreach (var f in Directory.GetFiles(Paths.Inbox, "*.json").OrderBy(x => x))
            {
                string text;
                try { text = Json.Str(Json.Obj(File.ReadAllText(f)), "text"); File.Delete(f); }
                catch { continue; }
                if (string.IsNullOrEmpty(text)) continue;
                var company = (WatermarkConfig.Load() ?? new WatermarkConfig()).company;
                using (var owner = new Form { TopMost = true, ShowInTaskbar = false, Opacity = 0 })
                {
                    owner.Show();
                    MessageBox.Show(owner, text, "הודעה מהתמיכה" + (string.IsNullOrEmpty(company) ? "" : " – " + company), MessageBoxButtons.OK, MessageBoxIcon.Information,
                        MessageBoxDefaultButton.Button1, MessageBoxOptions.RtlReading | MessageBoxOptions.RightAlign);
                }
            }
        }

        /// <summary>Opens the service-call page for this computer (like OmniPrint's "פתיחת קריאה"): the console gets a push.</summary>
        public static void OpenCall()
        {
            var url = AgentState.Load().ReportUrl;
            if (string.IsNullOrEmpty(url)) { MessageBox.Show("אין עדיין חיבור לשרת התמיכה. נסו שוב בעוד דקה.", "MiroDesk", MessageBoxButtons.OK, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button1, MessageBoxOptions.RtlReading | MessageBoxOptions.RightAlign); return; }
            try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); }
            catch (Exception e) { Util.Log("open call: " + e.Message); }
        }

        /// <summary>The user's own choice (per Windows user) to hide the support widget / watermark.</summary>
        public static bool WidgetHidden
        {
            get { try { using (var k = Registry.CurrentUser.OpenSubKey(@"Software\MiroDesk")) return k != null && (k.GetValue("HideWidget") as int? ?? 0) == 1; } catch { return false; } }
            set { try { using (var k = Registry.CurrentUser.CreateSubKey(@"Software\MiroDesk")) k.SetValue("HideWidget", value ? 1 : 0, RegistryValueKind.DWord); } catch { } }
        }

        /// <summary>HKCU\Control Panel\NotifyIconSettings\*: IsPromoted=1 for MiroDesk.exe, only where the user never chose
        /// (no IsPromoted value yet), so hiding it again in Windows settings is respected.</summary>
        static bool Promote()
        {
            try
            {
                using (var root = Registry.CurrentUser.OpenSubKey(@"Control Panel\NotifyIconSettings", true))
                {
                    if (root == null) return false;
                    bool found = false;
                    foreach (var name in root.GetSubKeyNames())
                        using (var k = root.OpenSubKey(name, true))
                        {
                            var path = k == null ? null : k.GetValue("ExecutablePath") as string;
                            if (path == null || !path.EndsWith(@"\MiroDesk.exe", StringComparison.OrdinalIgnoreCase)) continue;
                            found = true;
                            if (k.GetValue("IsPromoted") == null) { k.SetValue("IsPromoted", 1, RegistryValueKind.DWord); Util.Log("tray: icon shown next to the clock"); }
                        }
                    return found;
                }
            }
            catch (Exception e) { Util.Log("tray promote: " + e.Message); return true; }
        }

        /// <summary>The MiroDesk app icon (brand/mirodesk-icon.svg) with a status dot.</summary>
        static Icon MakeIcon(Color dot)
        {
            using (var b = new Bitmap(32, 32))
            using (var g = Graphics.FromImage(b))
            {
                g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
                g.InterpolationMode = System.Drawing.Drawing2D.InterpolationMode.HighQualityBicubic;
                var art = Brand.Icon();
                if (art != null) g.DrawImage(art, 0, 0, 32, 32);
                else using (var bg = new SolidBrush(Color.FromArgb(17, 36, 62))) g.FillRectangle(bg, 0, 0, 32, 32);
                using (var ring = new SolidBrush(Color.FromArgb(17, 36, 62))) g.FillEllipse(ring, 19, 19, 13, 13);
                using (var d = new SolidBrush(dot)) g.FillEllipse(d, 21, 21, 9, 9);
                return Icon.FromHandle(b.GetHicon());
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) { icon.Visible = false; icon.Dispose(); timer.Dispose(); foreach (var w in windows) w.Dispose(); }
            base.Dispose(disposing);
        }
    }
}
