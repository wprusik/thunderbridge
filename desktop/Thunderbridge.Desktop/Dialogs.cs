using System.Diagnostics;
using System.Drawing;

namespace Thunderbridge.Desktop;

internal sealed class AccountDialog : Form
{
    private readonly BridgeAccount original;
    private readonly TextBox username = new() { Dock = DockStyle.Fill };
    private readonly NumericUpDown imap = new() { Minimum = 1024, Maximum = 65535, Width = 100 };
    private readonly NumericUpDown smtp = new() { Minimum = 1024, Maximum = 65535, Width = 100 };
    private readonly CheckBox enabled = new() { Text = "Enable this account", AutoSize = true };

    internal BridgeAccount Account => original with
    {
        Username = username.Text.Trim(), ImapPort = (int)imap.Value, SmtpPort = (int)smtp.Value, Enabled = enabled.Checked
    };

    internal AccountDialog(BridgeAccount account, bool existing)
    {
        original = account;
        Text = existing ? "Edit account" : "Add Proton account";
        Font = new("Segoe UI", 10);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        StartPosition = FormStartPosition.CenterParent;
        MaximizeBox = MinimizeBox = ShowInTaskbar = false;
        ClientSize = new(450, 237);
        username.Text = account.Username;
        username.ReadOnly = existing;
        imap.Value = account.ImapPort;
        smtp.Value = account.SmtpPort;
        enabled.Checked = account.Enabled;
        username.AccessibleName = "Proton username";
        imap.AccessibleName = "IMAP TLS port";
        smtp.AccessibleName = "SMTP TLS port";

        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 5, Padding = new(18, 12, 18, 12) };
        layout.ColumnStyles.Add(new(SizeType.Absolute, 145));
        layout.ColumnStyles.Add(new(SizeType.Percent, 100));
        Controls.Add(layout);
        AddField("Proton username", username, 0);
        AddField("IMAP TLS port", imap, 1);
        AddField("SMTP TLS port", smtp, 2);
        layout.Controls.Add(enabled, 1, 3);

        var buttons = new FlowLayoutPanel { FlowDirection = FlowDirection.RightToLeft, Dock = DockStyle.Fill, AutoSize = true };
        var ok = new Button { Text = existing ? "Save" : "Continue", AutoSize = true, DialogResult = DialogResult.OK };
        var cancel = new Button { Text = "Cancel", AutoSize = true, DialogResult = DialogResult.Cancel };
        buttons.Controls.AddRange([ok, cancel]);
        layout.Controls.Add(buttons, 0, 4);
        layout.SetColumnSpan(buttons, 2);
        AcceptButton = ok;
        CancelButton = cancel;

        void AddField(string text, Control control, int row)
        {
            layout.RowStyles.Add(new(SizeType.Absolute, 39));
            layout.Controls.Add(new Label { Text = text, AutoSize = true, Anchor = AnchorStyles.Left }, 0, row);
            layout.Controls.Add(control, 1, row);
        }
    }
}

internal sealed class LoginPrompt : Form
{
    private readonly TextBox value = new() { Dock = DockStyle.Fill, UseSystemPasswordChar = true };
    private readonly Button submit;
    private readonly Button cancel;

    internal LoginPrompt(string title, string text, string? verificationUrl = null, string? reveal = null)
    {
        Text = title;
        Font = new("Segoe UI", 10);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        StartPosition = FormStartPosition.CenterParent;
        MaximizeBox = MinimizeBox = ShowInTaskbar = false;
        ClientSize = new(480, verificationUrl is null ? 145 : 212);
        value.AccessibleName = title;
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4, Padding = new(18, 12, 18, 12) };
        var message = new Label { Text = text, AutoSize = true, MaximumSize = new(431, 0), Margin = new(2, 0, 2, 11) };
        layout.Controls.Add(message);
        Controls.Add(layout);

        value.UseSystemPasswordChar = reveal is null;
        value.ReadOnly = reveal is not null;
        value.Text = reveal ?? "";
        value.Margin = new(2, 2, 2, 8);
        layout.Controls.Add(value);

        if (verificationUrl is not null)
        {
            var links = new FlowLayoutPanel { AutoSize = true, WrapContents = false };
            var browser = new Button { Text = "Open Proton verification", AutoSize = true };
            var save = new Button { Text = "Save browser helper", AutoSize = true };
            browser.Click += (_, _) => LaunchBrowser(verificationUrl);
            save.Click += (_, _) => ExportHelper();
            links.Controls.AddRange([browser, save]);
            layout.Controls.Add(links);
        }

        var row = new FlowLayoutPanel { FlowDirection = FlowDirection.RightToLeft, Dock = DockStyle.Fill, AutoSize = true };
        submit = new Button { Text = reveal is null ? "Continue" : "Close", AutoSize = true };
        cancel = new Button { Text = "Cancel", AutoSize = true, DialogResult = DialogResult.Cancel };
        row.Controls.Add(submit);
        if (reveal is null) row.Controls.Add(cancel);
        layout.Controls.Add(row);
        AcceptButton = submit;
        CancelButton = cancel;
        submit.Click += (_, _) =>
        {
            if (value.TextLength == 0) { value.Focus(); return; }
            DialogResult = DialogResult.OK;
            Close();
        };
        Shown += (_, _) => { value.Focus(); if (reveal is not null) value.SelectAll(); };
    }

    internal static async Task<string?> ShowAsync(Form owner, BridgeEvent step, CancellationToken token)
    {
        string? url = null;
        var (title, text) = step.Type switch
        {
            "password" => ("Proton password", "Enter the password you normally use to sign in to Proton."),
            "totp" => ("Two-factor authentication", "Enter the current code from your authenticator app."),
            "mailbox_password" => ("Mailbox password", "Enter the separate mailbox password for this Proton account."),
            "verification_code" => ("Proton verification", step.Destination == "email" ? "Enter the code Proton sent by email." : "Enter the code Proton sent by text message."),
            "captcha" => ("Proton verification", "Complete the CAPTCHA in your browser. The browser helper can send the result here automatically. You can also paste the verification token below."),
            _ => throw new InvalidDataException("The engine requested an unknown login step.")
        };
        if (step.Type == "captcha")
        {
            if (!BridgeProcess.IsVerificationUrl(step.Url)) throw new InvalidDataException("The engine supplied an untrusted verification URL.");
            url = step.Url;
        }

        var answer = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var prompt = new LoginPrompt(title, text, url);
        prompt.FormClosed += (_, _) =>
        {
            owner.Activate();
            answer.TrySetResult(prompt.DialogResult == DialogResult.OK ? prompt.value.Text : null);
            prompt.value.Clear();
        };
        prompt.Show(owner);
        if (url is not null) prompt.LaunchBrowser(url);
        using var cancel = token.Register(() =>
        {
            if (prompt.IsHandleCreated) prompt.BeginInvoke(() => prompt.Close());
        });
        return await answer.Task;
    }

    private void LaunchBrowser(string url)
    {
        try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true })?.Dispose(); }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error); }
    }

    private void ExportHelper()
    {
        using var dialog = new SaveFileDialog { FileName = "proton-hv-capture.user.js", Filter = "Browser userscript (*.user.js)|*.user.js" };
        if (dialog.ShowDialog(this) != DialogResult.OK) return;
        try
        {
            using var helper = typeof(LoginPrompt).Assembly.GetManifestResourceStream("Thunderbridge.Captcha.user.js")
                ?? throw new IOException("The packaged browser helper is missing.");
            AppPaths.WriteAtomically(dialog.FileName, helper.CopyTo);
            MessageBox.Show(this, "Import the file in your browser’s userscript manager, then reload the Proton verification page.", Text);
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error); }
    }
}
