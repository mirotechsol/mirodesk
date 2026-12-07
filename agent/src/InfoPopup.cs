using System;
using System.Drawing;
using System.Windows.Forms;

namespace MiroDesk
{
    /// <summary>Left click on the tray icon: a small card above the clock with the watermark details and the connection status.</summary>
    public class InfoPopup : Form
    {
        static InfoPopup current;
        static DateTime closedAt = DateTime.MinValue;

        public static void Toggle()
        {
            if (current != null && !current.IsDisposed) { current.Close(); return; }
            // the click that closed it (deactivate) must not reopen it at once
            if ((DateTime.Now - closedAt).TotalMilliseconds < 300) return;
            current = new InfoPopup();
            current.Show();
            current.Activate();
        }

        InfoPopup()
        {
            FormBorderStyle = FormBorderStyle.None;
            ShowInTaskbar = false;
            TopMost = true;
            StartPosition = FormStartPosition.Manual;
            RightToLeft = RightToLeft.Yes;
            BackColor = Color.FromArgb(17, 36, 62);
            ForeColor = Color.White;
            Padding = new Padding(16, 14, 16, 12);
            AutoScaleMode = AutoScaleMode.Dpi;

            var st = AgentState.Load();
            var ok = !st.Revoked && st.CloudOk && Util.Now() - st.LastContact < 1800;
            var flow = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false, Dock = DockStyle.Fill, RightToLeft = RightToLeft.Yes, BackColor = BackColor };

            var head = new FlowLayoutPanel { AutoSize = true, WrapContents = false, RightToLeft = RightToLeft.Yes, Margin = new Padding(0, 0, 0, 8), BackColor = BackColor };
            var art = Brand.Icon();
            if (art != null) head.Controls.Add(new PictureBox { Image = new Bitmap(art, 28, 28), Size = new Size(28, 28), Margin = new Padding(0, 0, 0, 0) });
            head.Controls.Add(new Label { Text = "MiroDesk", AutoSize = true, Font = new Font("Segoe UI", 12f, FontStyle.Bold), Margin = new Padding(8, 4, 0, 0) });
            flow.Controls.Add(head);

            flow.Controls.Add(new Label
            {
                Text = (st.Revoked ? "● המחשב הוסר מהניהול" : ok ? "● מחובר לתמיכה" : "● לא מחובר"),
                ForeColor = st.Revoked ? Color.Silver : ok ? Color.FromArgb(74, 222, 128) : Color.FromArgb(248, 113, 113),
                AutoSize = true, Font = new Font("Segoe UI", 9.5f, FontStyle.Bold), Margin = new Padding(0, 0, 0, 6)
            });
            var lines = WatermarkWindow.InfoLines(WatermarkConfig.Load());
            for (int i = 0; i < lines.Count; i++)
                flow.Controls.Add(new Label { Text = lines[i], AutoSize = true, Font = new Font("Segoe UI", i == 0 ? 10.5f : 10f, i == 0 ? FontStyle.Bold : FontStyle.Regular), Margin = new Padding(0, 2, 0, 2) });

            // protection status, when the console turned something on
            var prot = new System.Collections.Generic.List<string>();
            var lk = st.Lock ?? "off";
            if (!string.IsNullOrEmpty(st.Isolated)) prot.Add("⚠ זוהתה פעילות כופרה – המחשב מנותק מהרשת עד לשחרור מהתמיכה");
            else if (lk == "full") prot.Add("🔒 האינטרנט נעול על ידי מרכז הבקרה");
            else if (lk == "allow") prot.Add("🔒 גלישה לאתרים מאושרים בלבד");
            var flt = st.Filter == "family" ? "משפחתי" : st.Filter == "strict" ? "מחמיר" : st.Filter == "security" ? "אבטחה (אתרים מסוכנים)" : st.Filter == "custom" ? "חסימת אתרים" : "";
            if (flt != "") prot.Add("🛡 סינון תוכן: " + flt);
            if (st.Protected) prot.Add("🛡 הגנה מהסרה פעילה");
            if (st.Ransom) prot.Add("🛡 הגנת כופרה פעילה");
            if (prot.Count > 0)
            {
                flow.Controls.Add(new Label { Text = "מצב הגנה", AutoSize = true, ForeColor = Color.FromArgb(242, 169, 0), Font = new Font("Segoe UI", 10f, FontStyle.Bold), Margin = new Padding(0, 10, 0, 2) });
                foreach (var t in prot) flow.Controls.Add(new Label { Text = t, AutoSize = true, Font = new Font("Segoe UI", 10f), Margin = new Padding(0, 2, 0, 2) });
            }
            if (!string.IsNullOrEmpty(st.ReportUrl))
            {
                var call = new Button { Text = "פתיחת קריאת שירות", AutoSize = true, FlatStyle = FlatStyle.Flat, ForeColor = Color.FromArgb(17, 36, 62), BackColor = Color.FromArgb(242, 169, 0), Font = new Font("Segoe UI", 10f, FontStyle.Bold), Margin = new Padding(0, 10, 0, 0), Cursor = Cursors.Hand };
                call.FlatAppearance.BorderSize = 0;
                call.Click += (s, e) => { Close(); TrayContext.OpenCall(); };
                flow.Controls.Add(call);
            }
            if (!string.IsNullOrEmpty(st.RdId))
            {
                var copy = new Button { Text = "העתקת מזהה התמיכה", AutoSize = true, FlatStyle = FlatStyle.Flat, ForeColor = Color.White, BackColor = Color.FromArgb(29, 111, 224), Margin = new Padding(0, 6, 0, 0), Cursor = Cursors.Hand };
                copy.FlatAppearance.BorderSize = 0;
                copy.Click += (s, e) => { try { Clipboard.SetText(st.RdId); copy.Text = "הועתק ✓"; } catch { } };
                flow.Controls.Add(copy);
            }
            Controls.Add(flow);
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Deactivate += (s, e) => Close();
            KeyPreview = true;
            KeyDown += (s, e) => { if (e.KeyCode == Keys.Escape) Close(); };
        }

        protected override void OnLoad(EventArgs e)
        {
            base.OnLoad(e);
            // above the clock: bottom-right of the work area of the screen under the cursor
            var wa = Screen.FromPoint(Cursor.Position).WorkingArea;
            Location = new Point(wa.Right - Width - 12, wa.Bottom - Height - 12);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            using (var p = new Pen(Color.FromArgb(77, 166, 255), 1)) e.Graphics.DrawRectangle(p, 0, 0, Width - 1, Height - 1);
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            closedAt = DateTime.Now;
            if (current == this) current = null;
            base.OnFormClosed(e);
        }
    }
}
