using System;
using System.Drawing;
using System.Management;
using System.Windows.Forms;

namespace MiroDesk
{
    /// <summary>
    /// While a technician controls this computer, a thin strip at the top of every screen says so. It never blocks:
    /// clicks go through it, it takes no focus and it is not in the taskbar. RustDesk runs its connection manager
    /// ("--cm") in the user's session for as long as someone is connected; that is what we watch.
    /// </summary>
    public class RemoteBanner : Form
    {
        public const string Text0 = "במחשב זה מתבצעת שליטה מרחוק ע\"י מירוטק פתרונות";
        static readonly System.Collections.Generic.List<RemoteBanner> open = new System.Collections.Generic.List<RemoteBanner>();
        static bool lastActive;

        /// <summary>Called by the tray every few seconds.</summary>
        public static void Check()
        {
            bool active;
            try { active = SessionActive(); } catch { active = lastActive; }
            if (active && open.Count != Screen.AllScreens.Length) { Hide_(); foreach (var s in Screen.AllScreens) { var b = new RemoteBanner(s); b.Show(); open.Add(b); } Util.Log("tray: remote session banner on"); }
            else if (!active && open.Count > 0) { Hide_(); Util.Log("tray: remote session banner off"); }
            else foreach (var b in open) b.Place();
            lastActive = active;
        }
        static void Hide_() { foreach (var b in open) { try { b.Close(); b.Dispose(); } catch { } } open.Clear(); }

        static bool SessionActive()
        {
            var sid = System.Diagnostics.Process.GetCurrentProcess().SessionId;
            using (var q = new ManagementObjectSearcher("SELECT CommandLine, SessionId FROM Win32_Process WHERE Name='rustdesk.exe' OR Name='MiroDeskRemote.exe' OR Name='Mirotech.exe'"))
                foreach (ManagementObject o in q.Get())
                {
                    var cl = Convert.ToString(o["CommandLine"]) ?? "";
                    if (cl.IndexOf("--cm", StringComparison.OrdinalIgnoreCase) >= 0 && Convert.ToInt32(o["SessionId"]) == sid) return true;
                }
            return false;
        }

        readonly Screen screen;
        RemoteBanner(Screen s)
        {
            screen = s;
            FormBorderStyle = FormBorderStyle.None;
            ShowInTaskbar = false;
            TopMost = true;
            StartPosition = FormStartPosition.Manual;
            BackColor = Color.FromArgb(17, 36, 62);
            Opacity = 0.88;
            AutoScaleMode = AutoScaleMode.Dpi;
            Place();
        }

        void Place()
        {
            var w = Math.Min(560, screen.Bounds.Width - 40);
            var b = new Rectangle(screen.Bounds.Left + (screen.Bounds.Width - w) / 2, screen.Bounds.Top, w, 30);
            if (Bounds != b) Bounds = b;
        }

        protected override bool ShowWithoutActivation { get { return true; } }
        protected override CreateParams CreateParams
        {
            get
            {
                var cp = base.CreateParams;
                cp.ExStyle |= 0x80 /*TOOLWINDOW*/ | 0x8 /*TOPMOST*/ | 0x20 /*TRANSPARENT*/ | 0x80000 /*LAYERED*/ | 0x08000000 /*NOACTIVATE*/;
                return cp;
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;
            using (var p = new SolidBrush(Color.FromArgb(247, 128, 26))) g.FillRectangle(p, 0, Height - 3, Width, 3);
            using (var dot = new SolidBrush(Color.FromArgb(248, 113, 113))) g.FillEllipse(dot, Width - 22, 11, 9, 9);
            using (var f = new Font("Segoe UI", 10f, FontStyle.Bold))
            using (var b = new SolidBrush(Color.White))
            using (var sf = new StringFormat(StringFormatFlags.DirectionRightToLeft) { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center })
                g.DrawString(Text0, f, b, new RectangleF(0, 0, Width, Height - 3), sf);
        }
    }
}
