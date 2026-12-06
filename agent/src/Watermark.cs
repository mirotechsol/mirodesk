using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Drawing.Text;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace MiroDesk
{
    /// <summary>
    /// Desktop watermark: a per-pixel-alpha layered window placed on the desktop layer (inside WorkerW, behind the icons,
    /// like a wallpaper) on every screen. Click-through, never above the user's windows. If the desktop layer cannot be
    /// found (older shells), it falls back to a bottom-most click-through window.
    /// </summary>
    public class WatermarkWindow : Form
    {
        readonly Screen screen;
        WatermarkConfig cfg;
        public WatermarkWindow(Screen s, WatermarkConfig c)
        {
            screen = s; cfg = c;
            FormBorderStyle = FormBorderStyle.None;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.Manual;
            Bounds = s.Bounds;
        }
        protected override CreateParams CreateParams
        {
            get
            {
                var cp = base.CreateParams;
                cp.ExStyle |= WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE;
                return cp;
            }
        }
        protected override bool ShowWithoutActivation { get { return true; } }
        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            AttachToDesktop();
            Render();
        }
        public void Update(WatermarkConfig c) { cfg = c; Render(); }

        void AttachToDesktop()
        {
            var host = DesktopLayer();
            if (host != IntPtr.Zero)
            {
                SetParent(Handle, host);
                // coordinates are now relative to the desktop layer (virtual screen origin)
                var vs = SystemInformation.VirtualScreen;
                SetWindowPos(Handle, IntPtr.Zero, screen.Bounds.X - vs.X, screen.Bounds.Y - vs.Y, screen.Bounds.Width, screen.Bounds.Height, SWP_NOACTIVATE | SWP_SHOWWINDOW);
            }
            else SetWindowPos(Handle, HWND_BOTTOM, screen.Bounds.X, screen.Bounds.Y, screen.Bounds.Width, screen.Bounds.Height, SWP_NOACTIVATE | SWP_SHOWWINDOW);
        }

        /// <summary>The window that sits between the wallpaper and the icons (Windows 8 to 11, including 24H2).</summary>
        static IntPtr DesktopLayer()
        {
            var progman = FindWindow("Progman", null);
            if (progman == IntPtr.Zero) return IntPtr.Zero;
            IntPtr res;
            SendMessageTimeout(progman, 0x052C, IntPtr.Zero, IntPtr.Zero, 0, 1000, out res);   // ask Explorer to create the WorkerW layer
            // Windows 11 24H2+: WorkerW is a child of Progman
            var child = FindWindowEx(progman, IntPtr.Zero, "WorkerW", null);
            if (child != IntPtr.Zero) return child;
            // earlier: the WorkerW top-level window right after the one holding SHELLDLL_DefView
            IntPtr found = IntPtr.Zero;
            EnumWindows((top, p) =>
            {
                if (FindWindowEx(top, IntPtr.Zero, "SHELLDLL_DefView", null) != IntPtr.Zero)
                    found = FindWindowEx(IntPtr.Zero, top, "WorkerW", null);
                return true;
            }, IntPtr.Zero);
            return found;
        }

        void Render()
        {
            if (!IsHandleCreated || cfg == null) return;
            float scale = 1f;
            try { scale = Math.Max(1, GetDpiForWindow(Handle)) / 96f; } catch { using (var gg = CreateGraphics()) scale = gg.DpiX / 96f; }
            var lines = new System.Collections.Generic.List<string>();
            if (!string.IsNullOrEmpty(cfg.company)) lines.Add(cfg.company);
            var st0 = AgentState.Load();
            // the name from the installer / console (Hebrew) next to the Windows name the technician needs
            lines.Add("מחשב: " + (!string.IsNullOrEmpty(st0.Label) && st0.Label != Environment.MachineName ? st0.Label + " · " + Environment.MachineName : Environment.MachineName));
            var ip = Util.LocalIPv4();
            if (ip.Length > 0) lines.Add("IP: " + ip);
            if (!string.IsNullOrEmpty(cfg.phone)) lines.Add("תמיכה: " + cfg.phone);
            if (!string.IsNullOrEmpty(cfg.line)) lines.Add(cfg.line);
            var st = AgentState.Load();
            if (!string.IsNullOrEmpty(st.RdId)) lines.Add("מזהה תמיכה: " + FormatId(st.RdId));

            using (var bold = new Font("Segoe UI", 13f * scale, FontStyle.Bold, GraphicsUnit.Pixel))
            using (var reg = new Font("Segoe UI", 12f * scale, FontStyle.Regular, GraphicsUnit.Pixel))
            using (var bmp = new Bitmap(screen.Bounds.Width, screen.Bounds.Height, PixelFormat.Format32bppPArgb))
            using (var g = Graphics.FromImage(bmp))
            {
                g.Clear(Color.Transparent);
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.TextRenderingHint = TextRenderingHint.AntiAliasGridFit;
                Image logo = null;
                try { if (File.Exists(Paths.Logo)) using (var fs = new MemoryStream(File.ReadAllBytes(Paths.Logo))) logo = Image.FromStream(fs); } catch { }
                if (logo == null && Brand.Icon() != null) logo = new Bitmap(Brand.Icon()); // no customer logo → MiroDesk icon
                float lineH = 18 * scale, pad = 18 * scale;
                float textW = 0;
                for (int i = 0; i < lines.Count; i++) textW = Math.Max(textW, g.MeasureString(lines[i], i == 0 ? bold : reg).Width);
                float logoH = logo != null ? 40 * scale : 0, logoW = logo != null ? Math.Min(120 * scale, logo.Width * logoH / logo.Height) : 0;
                float blockW = Math.Max(textW, logoW), blockH = logoH + (logo != null ? 6 * scale : 0) + lines.Count * lineH;
                var work = screen.WorkingArea;
                // work area relative to this screen's bitmap (keeps the watermark above the taskbar)
                float left = work.Left - screen.Bounds.Left + pad, right = work.Right - screen.Bounds.Left - pad;
                float topY = work.Top - screen.Bounds.Top + pad, bottom = work.Bottom - screen.Bounds.Top - pad;
                var pos = cfg.position ?? "br";
                float x = pos.EndsWith("l") ? left : right - blockW;
                float y = pos.StartsWith("t") ? topY : bottom - blockH;
                var a = (int)Math.Round(Math.Max(10, Math.Min(90, cfg.opacity)) * 2.55);
                var align = pos.EndsWith("l") ? StringAlignment.Near : StringAlignment.Far;
                if (logo != null)
                {
                    var lx = pos.EndsWith("l") ? x : x + blockW - logoW;
                    using (var ia = new ImageAttributes())
                    {
                        ia.SetColorMatrix(new ColorMatrix { Matrix33 = a / 255f });
                        g.DrawImage(logo, new Rectangle((int)lx, (int)y, (int)logoW, (int)logoH), 0, 0, logo.Width, logo.Height, GraphicsUnit.Pixel, ia);
                    }
                    y += logoH + 6 * scale;
                }
                using (var shadow = new SolidBrush(Color.FromArgb(a / 2, 0, 0, 0)))
                using (var fg = new SolidBrush(Color.FromArgb(a, 255, 255, 255)))
                using (var sf = new StringFormat(StringFormatFlags.DirectionRightToLeft) { Alignment = align })
                {
                    if (align == StringAlignment.Near) sf.FormatFlags = 0;
                    for (int i = 0; i < lines.Count; i++)
                    {
                        var f = i == 0 ? bold : reg;
                        var r = new RectangleF(x, y + i * lineH, blockW, lineH + 4);
                        g.DrawString(lines[i], f, shadow, new RectangleF(r.X + 1, r.Y + 1, r.Width, r.Height), sf);
                        g.DrawString(lines[i], f, fg, r, sf);
                    }
                }
                if (logo != null) logo.Dispose();
                Apply(bmp);
            }
        }
        static string FormatId(string id) { var s = ""; for (int i = 0; i < id.Length; i++) { if (i > 0 && i % 3 == 0) s += " "; s += id[i]; } return s; }

        void Apply(Bitmap bmp)
        {
            var screenDc = GetDC(IntPtr.Zero);
            var memDc = CreateCompatibleDC(screenDc);
            var hBmp = bmp.GetHbitmap(Color.FromArgb(0));
            var old = SelectObject(memDc, hBmp);
            try
            {
                var size = new SIZE { cx = bmp.Width, cy = bmp.Height };
                var src = new POINT { x = 0, y = 0 };
                var blend = new BLENDFUNCTION { BlendOp = 0, BlendFlags = 0, SourceConstantAlpha = 255, AlphaFormat = 1 };
                UpdateLayeredWindow(Handle, screenDc, IntPtr.Zero, ref size, memDc, ref src, 0, ref blend, 2 /* ULW_ALPHA */);
            }
            finally
            {
                SelectObject(memDc, old); DeleteObject(hBmp); DeleteDC(memDc); ReleaseDC(IntPtr.Zero, screenDc);
            }
        }

        const int WS_EX_LAYERED = 0x80000, WS_EX_TRANSPARENT = 0x20, WS_EX_TOOLWINDOW = 0x80, WS_EX_NOACTIVATE = 0x8000000;
        const uint SWP_NOACTIVATE = 0x10, SWP_SHOWWINDOW = 0x40;
        static readonly IntPtr HWND_BOTTOM = new IntPtr(1);
        delegate bool EnumWindowsProc(IntPtr h, IntPtr p);
        [StructLayout(LayoutKind.Sequential)] struct POINT { public int x, y; }
        [StructLayout(LayoutKind.Sequential)] struct SIZE { public int cx, cy; }
        [StructLayout(LayoutKind.Sequential, Pack = 1)] struct BLENDFUNCTION { public byte BlendOp, BlendFlags, SourceConstantAlpha, AlphaFormat; }
        [DllImport("user32.dll")] static extern uint GetDpiForWindow(IntPtr h);
        [DllImport("user32.dll", SetLastError = true)] static extern IntPtr FindWindow(string cls, string name);
        [DllImport("user32.dll", SetLastError = true)] static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string cls, string name);
        [DllImport("user32.dll")] static extern bool EnumWindows(EnumWindowsProc f, IntPtr p);
        [DllImport("user32.dll")] static extern IntPtr SendMessageTimeout(IntPtr h, uint msg, IntPtr w, IntPtr l, uint flags, uint timeout, out IntPtr result);
        [DllImport("user32.dll")] static extern IntPtr SetParent(IntPtr child, IntPtr parent);
        [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint flags);
        [DllImport("user32.dll")] static extern bool UpdateLayeredWindow(IntPtr h, IntPtr dst, IntPtr pptDst, ref SIZE size, IntPtr src, ref POINT pptSrc, int key, ref BLENDFUNCTION blend, int flags);
        [DllImport("user32.dll")] static extern IntPtr GetDC(IntPtr h);
        [DllImport("user32.dll")] static extern int ReleaseDC(IntPtr h, IntPtr dc);
        [DllImport("gdi32.dll")] static extern IntPtr CreateCompatibleDC(IntPtr dc);
        [DllImport("gdi32.dll")] static extern bool DeleteDC(IntPtr dc);
        [DllImport("gdi32.dll")] static extern IntPtr SelectObject(IntPtr dc, IntPtr o);
        [DllImport("gdi32.dll")] static extern bool DeleteObject(IntPtr o);
    }
}
