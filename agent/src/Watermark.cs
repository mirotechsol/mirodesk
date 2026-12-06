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
    /// Watermark: a small per-pixel-alpha layered window, sized to the text block only, in a corner of each screen's
    /// work area (above the taskbar). Click-through, never takes focus, kept top-most like the Windows activation
    /// watermark. (v1.1.1 placed it on the desktop layer behind the icons; that layer is not reliable on new Windows 11
    /// builds, so the watermark did not show.)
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
            Bounds = new Rectangle(s.WorkingArea.Right - 2, s.WorkingArea.Bottom - 2, 1, 1);
        }
        protected override CreateParams CreateParams
        {
            get
            {
                var cp = base.CreateParams;
                cp.ExStyle |= WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TOPMOST;
                return cp;
            }
        }
        protected override bool ShowWithoutActivation { get { return true; } }
        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            try { Render(); } catch (Exception ex) { Util.Log("watermark: " + ex.Message); }
        }
        public void Update(WatermarkConfig c) { cfg = c; Render(); }
        /// <summary>Called from the tray timer: stays above other top-most windows that come and go.</summary>
        public void KeepOnTop()
        {
            if (IsHandleCreated) SetWindowPos(Handle, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOACTIVATE | SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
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
            using (var measure = new Bitmap(1, 1))
            using (var mg = Graphics.FromImage(measure))
            {
                Image logo = null;
                try { if (File.Exists(Paths.Logo)) using (var fs = new MemoryStream(File.ReadAllBytes(Paths.Logo))) logo = Image.FromStream(fs); } catch { }
                if (logo == null && Brand.Icon() != null) logo = new Bitmap(Brand.Icon()); // no customer logo → MiroDesk icon
                float lineH = 18 * scale, pad = 14 * scale, edge = 10 * scale;
                float textW = 0;
                for (int i = 0; i < lines.Count; i++) textW = Math.Max(textW, mg.MeasureString(lines[i], i == 0 ? bold : reg).Width);
                float logoH = logo != null ? 40 * scale : 0, logoW = logo != null ? Math.Min(120 * scale, logo.Width * logoH / logo.Height) : 0;
                float blockW = Math.Max(textW, logoW), blockH = logoH + (logo != null ? 6 * scale : 0) + lines.Count * lineH;
                int bw = (int)Math.Ceiling(blockW + 2 * edge), bh = (int)Math.Ceiling(blockH + 2 * edge + 4);
                var work = screen.WorkingArea;
                var pos = cfg.position ?? "br";
                int sx = pos.EndsWith("l") ? (int)(work.Left + pad) : (int)(work.Right - pad) - bw;
                int sy = pos.StartsWith("t") ? (int)(work.Top + pad) : (int)(work.Bottom - pad) - bh;
                float x = edge, y = edge;
            using (var bmp = new Bitmap(bw, bh, PixelFormat.Format32bppPArgb))
            using (var g = Graphics.FromImage(bmp))
            {
                g.Clear(Color.Transparent);
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.TextRenderingHint = TextRenderingHint.AntiAliasGridFit;
                // drawn opaque; the console's opacity is applied to the whole window. A navy panel keeps it readable over any
                // window (white pages included); 10..90% in the console maps to 46..94% on screen.
                opacity = (byte)Math.Round((40 + 0.6 * Math.Max(10, Math.Min(90, cfg.opacity))) * 2.55);
                var a = 255;
                using (var panel = new SolidBrush(Color.FromArgb(205, 17, 36, 62)))
                using (var path = RoundRect(new RectangleF(0, 0, bw - 1, bh - 1), 8 * scale))
                    g.FillPath(panel, path);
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
                Apply(bmp, sx, sy);
            }
            }
        }
        byte opacity = 160;
        static GraphicsPath RoundRect(RectangleF r, float rad)
        {
            var p = new GraphicsPath(); float d = rad * 2;
            p.AddArc(r.X, r.Y, d, d, 180, 90); p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90); p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            p.CloseFigure(); return p;
        }
        static string FormatId(string id) { var s = ""; for (int i = 0; i < id.Length; i++) { if (i > 0 && i % 3 == 0) s += " "; s += id[i]; } return s; }

        void Apply(Bitmap bmp, int sx, int sy)
        {
            var screenDc = GetDC(IntPtr.Zero);
            var memDc = CreateCompatibleDC(screenDc);
            var hBmp = bmp.GetHbitmap(Color.FromArgb(0));
            var old = SelectObject(memDc, hBmp);
            try
            {
                var size = new SIZE { cx = bmp.Width, cy = bmp.Height };
                var src = new POINT { x = 0, y = 0 };
                var dst = new POINT { x = sx, y = sy };
                var blend = new BLENDFUNCTION { BlendOp = 0, BlendFlags = 0, SourceConstantAlpha = opacity, AlphaFormat = 1 };
                if (!UpdateLayeredWindow(Handle, screenDc, ref dst, ref size, memDc, ref src, 0, ref blend, 2 /* ULW_ALPHA */)) Util.Log("watermark: UpdateLayeredWindow error " + Marshal.GetLastWin32Error());
                KeepOnTop();
            }
            finally
            {
                SelectObject(memDc, old); DeleteObject(hBmp); DeleteDC(memDc); ReleaseDC(IntPtr.Zero, screenDc);
            }
        }

        const int WS_EX_TOPMOST = 0x8, WS_EX_LAYERED = 0x80000, WS_EX_TRANSPARENT = 0x20, WS_EX_TOOLWINDOW = 0x80, WS_EX_NOACTIVATE = 0x8000000;
        const uint SWP_NOSIZE = 0x1, SWP_NOMOVE = 0x2, SWP_NOACTIVATE = 0x10, SWP_SHOWWINDOW = 0x40;
        static readonly IntPtr HWND_TOPMOST = new IntPtr(-1);
        [StructLayout(LayoutKind.Sequential)] struct POINT { public int x, y; }
        [StructLayout(LayoutKind.Sequential)] struct SIZE { public int cx, cy; }
        [StructLayout(LayoutKind.Sequential, Pack = 1)] struct BLENDFUNCTION { public byte BlendOp, BlendFlags, SourceConstantAlpha, AlphaFormat; }
        [DllImport("user32.dll")] static extern uint GetDpiForWindow(IntPtr h);
        [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint flags);
        [DllImport("user32.dll", SetLastError = true)] static extern bool UpdateLayeredWindow(IntPtr h, IntPtr dst, ref POINT pptDst, ref SIZE size, IntPtr src, ref POINT pptSrc, int key, ref BLENDFUNCTION blend, int flags);
        [DllImport("user32.dll")] static extern IntPtr GetDC(IntPtr h);
        [DllImport("user32.dll")] static extern int ReleaseDC(IntPtr h, IntPtr dc);
        [DllImport("gdi32.dll")] static extern IntPtr CreateCompatibleDC(IntPtr dc);
        [DllImport("gdi32.dll")] static extern bool DeleteDC(IntPtr dc);
        [DllImport("gdi32.dll")] static extern IntPtr SelectObject(IntPtr dc, IntPtr o);
        [DllImport("gdi32.dll")] static extern bool DeleteObject(IntPtr o);
    }
}
