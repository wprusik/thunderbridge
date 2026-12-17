using System.ComponentModel;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using PanelTheme = Thunderbridge.Desktop.Appearance;

namespace Thunderbridge.Desktop;

internal static class Appearance
{
    internal static readonly Color Canvas = Color.FromArgb(13, 19, 34);
    internal static readonly Color Surface = Color.FromArgb(23, 31, 51);
    internal static readonly Color Input = Color.FromArgb(16, 23, 41);
    internal static readonly Color Line = Color.FromArgb(48, 61, 89);
    internal static readonly Color Ink = Color.FromArgb(245, 247, 254);
    internal static readonly Color Muted = Color.FromArgb(171, 183, 210);
    internal static readonly Color Accent = Color.FromArgb(118, 89, 222);
    internal static readonly Color AccentHover = Color.FromArgb(121, 91, 221);
    internal static readonly Color AccentInk = Color.FromArgb(196, 176, 255);
    internal static readonly Color Success = Color.FromArgb(106, 224, 172);
    internal static readonly Color Error = Color.FromArgb(255, 161, 168);

    internal static GraphicsPath Round(Rectangle bounds, int radius)
    {
        int diameter = Math.Min(radius * 2, Math.Min(bounds.Width, bounds.Height));
        var path = new GraphicsPath();
        if (diameter <= 0) return path;
        path.AddArc(bounds.Left, bounds.Top, diameter, diameter, 180, 90);
        path.AddArc(bounds.Right - diameter, bounds.Top, diameter, diameter, 270, 90);
        path.AddArc(bounds.Right - diameter, bounds.Bottom - diameter, diameter, diameter, 0, 90);
        path.AddArc(bounds.Left, bounds.Bottom - diameter, diameter, diameter, 90, 90);
        path.CloseFigure();
        return path;
    }

    internal static void StyleForm(Form form)
    {
        form.BackColor = Canvas;
        form.ForeColor = Ink;
        form.Font = new("Segoe UI", 10);
        form.AutoScaleMode = AutoScaleMode.Dpi;
        form.HandleCreated += (_, _) =>
        {
            int enabled = 1;
            _ = DwmSetWindowAttribute(form.Handle, 20, ref enabled, sizeof(int));
        };
    }

    internal static void StyleInput(Control input)
    {
        input.BackColor = Input;
        input.ForeColor = Ink;
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(nint window, uint attribute, ref int value, uint size);
}

internal sealed class SurfacePanel : TableLayoutPanel
{
    internal SurfacePanel()
    {
        BackColor = Appearance.Surface;
        DoubleBuffered = true;
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
        e.Graphics.Clear(Parent?.BackColor ?? Appearance.Canvas);
        if (ClientSize.Width < 2 || ClientSize.Height < 2) return;
        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
        using var shape = Appearance.Round(new(0, 0, Width - 1, Height - 1), 16);
        using var fill = new SolidBrush(Appearance.Surface);
        using var rim = new Pen(Appearance.Line);
        e.Graphics.FillPath(fill, shape);
        e.Graphics.DrawPath(rim, shape);
    }
}

internal sealed class PanelButton : Button
{
    private bool hovered;
    private bool pressed;
    private bool primary;

    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    internal bool Primary
    {
        get => primary;
        set
        {
            if (primary == value) return;
            primary = value;
            Invalidate();
        }
    }

    internal PanelButton(string caption, bool primary = false)
    {
        this.primary = primary;
        Text = caption;
        AutoSize = true;
        MinimumSize = new(70, 37);
        Margin = new(0, 4, 8, 4);
        Padding = new(12, 4, 12, 4);
        FlatStyle = FlatStyle.Flat;
        FlatAppearance.BorderSize = 0;
        UseVisualStyleBackColor = false;
        ForeColor = Appearance.Ink;
        Cursor = Cursors.Hand;
        DoubleBuffered = true;
    }

    public override Size GetPreferredSize(Size proposedSize)
    {
        var textSize = TextRenderer.MeasureText(Text, Font);
        return new(Math.Max(MinimumSize.Width, textSize.Width + Padding.Horizontal),
            Math.Max(MinimumSize.Height, textSize.Height + Padding.Vertical + 8));
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        e.Graphics.Clear(Parent?.BackColor ?? Appearance.Surface);
        if (Width < 3 || Height < 3) return;
        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
        using var path = Appearance.Round(new(1, 1, Width - 3, Height - 3), 9);
        Color background = !Enabled ? Appearance.Input : primary
            ? pressed ? Color.FromArgb(97, 72, 185) : hovered ? Appearance.AccentHover : Appearance.Accent
            : pressed ? Appearance.Surface : hovered ? Appearance.Line : Appearance.Input;
        using var fill = new SolidBrush(background);
        using var border = new Pen(Focused && Enabled ? Appearance.AccentInk : primary && Enabled ? background : Appearance.Line);
        e.Graphics.FillPath(fill, path);
        e.Graphics.DrawPath(border, path);
        TextRenderer.DrawText(e.Graphics, Text, Font, ClientRectangle, Enabled ? Appearance.Ink : Appearance.Muted,
            TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding);
    }

    protected override void OnMouseEnter(EventArgs e) { hovered = true; Invalidate(); base.OnMouseEnter(e); }
    protected override void OnMouseLeave(EventArgs e) { hovered = false; Invalidate(); base.OnMouseLeave(e); }
    protected override void OnMouseDown(MouseEventArgs e) { pressed = e.Button == MouseButtons.Left; Invalidate(); base.OnMouseDown(e); }
    protected override void OnMouseUp(MouseEventArgs e) { pressed = false; Invalidate(); base.OnMouseUp(e); }
    protected override void OnMouseCaptureChanged(EventArgs e) { pressed = false; Invalidate(); base.OnMouseCaptureChanged(e); }
    protected override void OnGotFocus(EventArgs e) { Invalidate(); base.OnGotFocus(e); }
    protected override void OnLostFocus(EventArgs e) { Invalidate(); base.OnLostFocus(e); }
}

internal sealed class StartSwitch : CheckBox
{
    internal StartSwitch()
    {
        AutoCheck = false;
        AutoSize = true;
        Text = "Start with Windows";
        MinimumSize = new(42, 37);
        Margin = new(8, 4, 14, 4);
        Cursor = Cursors.Hand;
        DoubleBuffered = true;
    }

    public override Size GetPreferredSize(Size proposedSize) => new(47 + TextRenderer.MeasureText(Text, Font).Width,
        Math.Max(37, Font.Height + 13));

    protected override void OnPaint(PaintEventArgs e)
    {
        e.Graphics.Clear(Parent?.BackColor ?? PanelTheme.Surface);
        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
        int top = (Height - 20) / 2;
        using var rail = PanelTheme.Round(new(1, top, 36, 20), 11);
        using var fill = new SolidBrush(Checked && Enabled ? PanelTheme.Accent : PanelTheme.Input);
        using var border = new Pen(Focused && Enabled ? PanelTheme.AccentInk : PanelTheme.Line);
        using var thumb = new SolidBrush(Enabled ? PanelTheme.Ink : PanelTheme.Muted);
        e.Graphics.FillPath(fill, rail);
        e.Graphics.DrawPath(border, rail);
        e.Graphics.FillEllipse(thumb, Checked ? 20 : 5, top + 4, 12, 12);
        TextRenderer.DrawText(e.Graphics, Text, Font, new Rectangle(46, 0, Math.Max(0, Width - 46), Height),
            Enabled ? PanelTheme.Ink : PanelTheme.Muted, TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding);
    }

    protected override void OnGotFocus(EventArgs e) { Invalidate(); base.OnGotFocus(e); }
    protected override void OnLostFocus(EventArgs e) { Invalidate(); base.OnLostFocus(e); }
}

internal sealed class BridgeMark : Control
{
    internal BridgeMark()
    {
        Size = new(58, 58);
        Margin = new(0, 4, 15, 0);
        TabStop = false;
        DoubleBuffered = true;
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        e.Graphics.Clear(Parent?.BackColor ?? Appearance.Canvas);
        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
        using var tile = Appearance.Round(new(0, 0, Width - 1, Height - 1), 15);
        using var gradient = new LinearGradientBrush(ClientRectangle, Color.FromArgb(141, 103, 238), Color.FromArgb(76, 63, 180), 65f);
        e.Graphics.FillPath(gradient, tile);
        float scale = Width / 58f;
        e.Graphics.ScaleTransform(scale, scale);
        using var glyph = new Pen(Appearance.Ink, 2.4f) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round };
        e.Graphics.DrawLines(glyph, [new Point(13, 37), new(20, 37), new(20, 23), new(29, 17), new(38, 23), new(38, 37), new(45, 37)]);
        e.Graphics.DrawArc(glyph, 20, 29, 18, 19, 180, 180);
    }
}

internal sealed class AccountGrid : DataGridView
{
    internal AccountGrid() => DoubleBuffered = true;
}

internal sealed class ServiceIndicator : Label
{
    internal ServiceIndicator()
    {
        AutoSize = true;
        Padding = new(20, 0, 0, 0);
        Margin = new(0, 1, 0, 4);
        Font = new("Segoe UI", 13, FontStyle.Bold);
    }

    internal void Update(bool running, bool transitioning)
    {
        Text = transitioning ? "Bridge changing status" : running ? "Bridge running" : "Bridge stopped";
        ForeColor = transitioning ? Appearance.AccentInk : running ? Appearance.Success : Appearance.Muted;
        Invalidate();
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
        using var fill = new SolidBrush(ForeColor);
        int size = Math.Max(7, Font.Height / 3);
        e.Graphics.FillEllipse(fill, 2, (Height - size) / 2, size, size);
    }
}
