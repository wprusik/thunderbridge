using System.Diagnostics;
using System.Drawing;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Thunderbridge.Desktop;

internal sealed class Dashboard : Form
{
    private readonly SettingsStore store;
    private BridgeSettings settings;
    private readonly AccountGrid list = new();
    private readonly Control emptyAccounts = AccountPlaceholder();
    private readonly ServiceIndicator serviceStatus = new();
    private readonly Label serviceDescription = Label("", 10, color: Appearance.Muted);
    private readonly Label accountDetails = Label("", 10, color: Appearance.Muted);
    private readonly Label feedback = Label("", 10, color: Appearance.Muted);
    private readonly PanelButton startStop = new("Start bridge");
    private readonly CheckBox automatic = new StartSwitch();
    private readonly Button updateService = Button("Update service");
    private readonly Button removeService = Button("Remove service");
    private readonly PanelButton add = new("Add account");
    private readonly Button edit = Button("Edit connection");
    private readonly Button reconnect = Button("Sign in again");
    private readonly Button remove = Button("Remove account");
    private readonly Button password = Button("Show bridge password");
    private readonly Button certificate = Button("Export TLS certificate");
    private readonly FlowLayoutPanel accountTools;
    private readonly System.Windows.Forms.Timer poll = new() { Interval = 2000 };
    private readonly CancellationTokenSource lifetime = new();
    private ServiceSnapshot service = new(false, false, false);
    private BridgeWorker? manualWorker;
    private bool busy;
    private bool closing;

    internal Dashboard(SettingsStore store)
    {
        this.store = store;
        settings = store.Load();
        Text = "Thunderbridge";
        StartPosition = FormStartPosition.CenterScreen;
        MinimumSize = new Size(770, 620);
        ClientSize = new Size(930, 670);
        Appearance.StyleForm(this);

        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(28, 22, 28, 18), ColumnCount = 1, RowCount = 4 };
        layout.RowStyles.Add(new(SizeType.AutoSize));
        layout.RowStyles.Add(new(SizeType.AutoSize));
        layout.RowStyles.Add(new(SizeType.Percent, 100));
        layout.RowStyles.Add(new(SizeType.AutoSize));
        Controls.Add(layout);

        var brand = new FlowLayoutPanel { AutoSize = true, FlowDirection = FlowDirection.TopDown, WrapContents = false, Margin = Padding.Empty };
        brand.Controls.Add(Label("Thunderbridge", 24, bold: true));
        brand.Controls.Add(Label("Proton Mail for your desktop mail client", 10, color: Appearance.Muted));
        var header = Row(new BridgeMark(), brand);
        header.Margin = new Padding(0, 0, 0, 18);
        layout.Controls.Add(header, 0, 0);

        var serviceCard = Card(3);
        serviceCard.Margin = new Padding(0, 0, 0, 15);
        serviceCard.Controls.Add(serviceStatus, 0, 0);
        serviceCard.Controls.Add(serviceDescription, 0, 1);
        serviceCard.Controls.Add(Row(startStop, automatic, updateService, removeService), 0, 2);
        layout.Controls.Add(serviceCard, 0, 1);

        var accountCard = Card(5);
        accountCard.RowStyles.Add(new(SizeType.AutoSize));
        accountCard.RowStyles.Add(new(SizeType.AutoSize));
        accountCard.RowStyles.Add(new(SizeType.Percent, 100));
        accountCard.RowStyles.Add(new(SizeType.AutoSize));
        accountCard.RowStyles.Add(new(SizeType.AutoSize));
        accountCard.Controls.Add(Label("Proton accounts", 15, bold: true), 0, 0);
        accountCard.Controls.Add(Row(add, edit, reconnect, remove), 0, 1);
        ConfigureList();
        var accounts = new Panel { Dock = DockStyle.Fill, BackColor = Appearance.Input, Margin = new(0, 10, 0, 10), MinimumSize = new(0, 68) };
        accounts.Controls.Add(list);
        accounts.Controls.Add(emptyAccounts);
        accountCard.Controls.Add(accounts, 0, 2);
        accountCard.Controls.Add(accountDetails, 0, 3);
        accountTools = Row(password, certificate);
        accountCard.Controls.Add(accountTools, 0, 4);
        layout.Controls.Add(accountCard, 0, 2);
        feedback.Margin = new Padding(0, 12, 0, 0);
        feedback.Visible = false;
        layout.Controls.Add(feedback, 0, 3);
        layout.SizeChanged += (_, _) => feedback.MaximumSize = new(Math.Max(280, layout.ClientSize.Width - layout.Padding.Horizontal), 0);

        add.Click += async (_, _) => await RunAsync(EditOrAddAsync);
        edit.Click += async (_, _) => await RunAsync(EditOrAddSelectedAsync);
        reconnect.Click += async (_, _) => await RunAsync(ReconnectAsync);
        remove.Click += async (_, _) => await RunAsync(RemoveAccountAsync);
        password.Click += async (_, _) => await RunAsync(ShowPasswordAsync);
        certificate.Click += async (_, _) => await RunAsync(ExportCertificateAsync);
        startStop.Click += async (_, _) => await RunAsync(ToggleRunningAsync);
        automatic.Click += async (_, _) => await RunAsync(ToggleAutomaticAsync);
        updateService.Click += async (_, _) => await RunAsync(UpdateServiceAsync);
        removeService.Click += async (_, _) => await RunAsync(RemoveServiceAsync);
        list.SelectionChanged += (_, _) => RefreshControls();
        poll.Tick += (_, _) => { if (!busy) RefreshService(); };
        FormClosing += ClosePanel;

        ReloadAccounts();
        RefreshService();
        poll.Start();
    }

    private void ConfigureList()
    {
        list.Dock = DockStyle.Fill;
        list.Margin = Padding.Empty;
        list.BackgroundColor = Appearance.Input;
        list.BorderStyle = BorderStyle.None;
        list.GridColor = Appearance.Line;
        list.CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal;
        list.ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.None;
        list.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
        list.MultiSelect = false;
        list.ReadOnly = true;
        list.AllowUserToAddRows = false;
        list.AllowUserToDeleteRows = false;
        list.AllowUserToResizeRows = false;
        list.RowHeadersVisible = false;
        list.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
        list.EnableHeadersVisualStyles = false;
        list.ColumnHeadersDefaultCellStyle.BackColor = Appearance.Line;
        list.ColumnHeadersDefaultCellStyle.ForeColor = Appearance.Ink;
        list.ColumnHeadersDefaultCellStyle.SelectionBackColor = Appearance.Line;
        list.ColumnHeadersDefaultCellStyle.SelectionForeColor = Appearance.Ink;
        list.ColumnHeadersDefaultCellStyle.Padding = new(10, 0, 5, 0);
        list.ColumnHeadersHeight = 38;
        list.DefaultCellStyle.BackColor = Appearance.Input;
        list.DefaultCellStyle.ForeColor = Appearance.Ink;
        list.DefaultCellStyle.SelectionBackColor = Color.FromArgb(57, 47, 101);
        list.DefaultCellStyle.SelectionForeColor = Appearance.Ink;
        list.DefaultCellStyle.Padding = new(10, 0, 5, 0);
        list.RowTemplate.Height = 42;
        list.AccessibleName = "Proton Mail accounts";
        foreach (var (key, title, size) in new[] { ("Name", "Proton username", 36), ("State", "State", 16), ("Security", "Security", 22), ("Imap", "IMAP", 13), ("Smtp", "SMTP", 13) })
        {
            list.Columns.Add(new DataGridViewTextBoxColumn { Name = key, HeaderText = title, FillWeight = size, SortMode = DataGridViewColumnSortMode.NotSortable });
        }
    }

    private BridgeAccount? Selected => list.CurrentRow?.Tag as BridgeAccount;
    private bool Running => service.Running || manualWorker is { Completion.IsCompleted: false };

    private void RefreshService()
    {
        try { service = WindowsService.Query(); }
        catch (Exception ex) { Notify(ex.Message, error: true); }
        RefreshControls();
    }

    private void RefreshControls()
    {
        var selected = Selected;
        var available = settings.Accounts.Any(account => account.Enabled);
        bool transitioning = service.State is "Starting…" or "Stopping…";
        startStop.Text = Running ? "Stop bridge" : "Start bridge";
        startStop.Primary = available && !Running;
        startStop.Enabled = !busy && !transitioning && (Running || available);
        serviceStatus.Update(Running, transitioning);
        serviceDescription.Text = service.State ?? (service.Automatic
            ? "Starts before Windows sign-in and keeps running when you close the panel."
            : service.Installed ? "The installed service can run with the panel closed." : "Manual mode runs while this panel is open.");
        automatic.Checked = service.Automatic;
        automatic.Enabled = !busy && !transitioning && (service.Automatic || available);
        updateService.Visible = removeService.Visible = service.Installed;
        updateService.Enabled = removeService.Enabled = !busy && !transitioning;
        add.Primary = !available;
        add.Enabled = !busy && !transitioning && settings.Accounts.Count < 32;
        edit.Enabled = reconnect.Enabled = remove.Enabled = !busy && !transitioning && selected is not null;
        password.Enabled = !busy && selected?.ProtectedPassword is not null;
        certificate.Enabled = !busy && settings.Accounts.Any(account => account.UseTls);
        list.Enabled = !busy;
        bool hasAccounts = settings.Accounts.Count > 0;
        list.Visible = hasAccounts;
        emptyAccounts.Visible = !hasAccounts;
        edit.Visible = reconnect.Visible = remove.Visible = accountTools.Visible = hasAccounts;
        accountDetails.Visible = selected is not null;
        accountDetails.Text = $"Server 127.0.0.1  ·  {SecurityLabel(selected)}  ·  Normal password";
    }

    private static string SecurityLabel(BridgeAccount? account) => account?.UseTls == false ? "No encryption" : "SSL/TLS";

    private void ReloadAccounts(string? select = null)
    {
        select ??= Selected?.Username;
        list.Rows.Clear();
        foreach (var account in settings.Accounts)
        {
            int row = list.Rows.Add(account.Username, account.Enabled ? "Enabled" : "Disabled", SecurityLabel(account), account.ImapPort, account.SmtpPort);
            list.Rows[row].Tag = account;
            if (account.Username == select) list.CurrentCell = list.Rows[row].Cells[0];
        }
        RefreshControls();
    }

    private async Task RunAsync(Func<Task> action)
    {
        if (busy) return;
        busy = true;
        Notify("");
        RefreshControls();
        try { await action(); }
        catch (OperationCanceledException) { Notify("Canceled."); }
        catch (Exception ex) { Notify(ex.Message, error: true); }
        finally
        {
            busy = false;
            RefreshService();
        }
    }

    private Task EditOrAddAsync() => EditAccountAsync(null);
    private Task EditOrAddSelectedAsync() => EditAccountAsync(Selected);

    private async Task EditAccountAsync(BridgeAccount? previous)
    {
        using var form = new AccountDialog(previous ?? SettingsStore.NextAccount("", settings.Accounts), previous is not null, settings.Accounts);
        if (form.ShowDialog(this) != DialogResult.OK) return;
        var account = form.Account;
        var proposed = new BridgeSettings(previous is null ? [..settings.Accounts, account]
            : settings.Accounts.Select(item => item == previous ? account : item).ToList());
        await EnsureServiceSupportsConnectionsAsync(proposed);
        await WithBridgePausedAsync(async () =>
        {
            if (previous is null)
            {
                account = await LoginAsync(account);
                proposed.Accounts[^1] = account;
            }
            Save(proposed, account.Username);
        });
        Notify(previous is null ? "Account added. Use its bridge password in your mail client."
            : previous.UseTls != account.UseTls ? $"Account saved. Set IMAP and SMTP to {SecurityLabel(account)} in your mail client."
            : "Account settings saved.");
    }

    private async Task ReconnectAsync()
    {
        if (Selected is not { } account) return;
        if (MessageBox.Show(this, "Signing in again creates a new bridge password. Update both passwords in your mail client afterward.",
            "Sign in again", MessageBoxButtons.OKCancel, MessageBoxIcon.Information) != DialogResult.OK) return;
        await WithBridgePausedAsync(async () =>
        {
            var replacement = await LoginAsync(account);
            Save(new(settings.Accounts.Select(item => item == account ? replacement : item).ToList()), account.Username);
        });
        Notify("New bridge password saved. Update IMAP and SMTP in your mail client.");
    }

    private async Task RemoveAccountAsync()
    {
        if (Selected is not { } account) return;
        if (MessageBox.Show(this, $"Remove {account.Username} and its local session from this bridge?",
            "Remove account", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
        await WithBridgePausedAsync(async () =>
        {
            // Save the account list first so a later startup cannot expose a removed account.
            var previous = settings;
            Save(new(settings.Accounts.Where(item => item != account).ToList()));
            try { await BridgeProcess.RunCommandAsync(AppPaths.CorePath, AppPaths.StateDirectory, "logout", account.Username); }
            catch
            {
                Save(previous, account.Username);
                throw;
            }
        });
        Notify("Account and local session removed.");
    }

    private void Save(BridgeSettings updated, string? select = null)
    {
        store.Save(updated);
        settings = updated;
        ReloadAccounts(select);
    }

    private async Task<BridgeAccount> LoginAsync(BridgeAccount account)
    {
        Notify($"Signing in to Proton as {account.Username}…");
        var newPassword = await BridgeProcess.AuthenticateAsync(AppPaths.CorePath, AppPaths.StateDirectory,
            account.Username, (status, token) => LoginPrompt.ShowAsync(this, status, token), lifetime.Token);
        return account with { ProtectedPassword = UserSecret.Protect(newPassword) };
    }

    private Task ShowPasswordAsync()
    {
        if (Selected?.ProtectedPassword is { } protectedPassword)
        {
            using var prompt = new LoginPrompt("Bridge password", "Use this password in both the IMAP and SMTP settings.",
                reveal: UserSecret.Unprotect(protectedPassword));
            prompt.ShowDialog(this);
        }
        return Task.CompletedTask;
    }

    private async Task ExportCertificateAsync()
    {
        using var dialog = new SaveFileDialog { Filter = "Certificate (*.pem)|*.pem", FileName = "thunderbridge-certificate.pem", AddExtension = true };
        if (dialog.ShowDialog(this) != DialogResult.OK) return;
        await BridgeProcess.RunCommandAsync(AppPaths.CorePath, AppPaths.StateDirectory, "export-cert", "--out", dialog.FileName);
        using var exported = X509Certificate2.CreateFromPem(await File.ReadAllTextAsync(dialog.FileName));
        var fingerprint = exported.GetCertHashString(HashAlgorithmName.SHA256);
        MessageBox.Show(this, $"Compare the mail client’s SHA-256 fingerprint with this value before trusting the local certificate.\n\n{fingerprint}",
            "Thunderbridge TLS certificate", MessageBoxButtons.OK, MessageBoxIcon.Information);
        Notify("Certificate exported.");
    }

    private async Task WithBridgePausedAsync(Func<Task> change)
    {
        RefreshService();
        bool wasRunning = Running || service.State == "Starting…";
        bool startWhenEnabled = service.Automatic && !settings.Accounts.Any(account => account.Enabled);
        if (wasRunning) await StopAsync();
        try { await change(); }
        catch (Exception changeError)
        {
            if (wasRunning && settings.Accounts.Any(account => account.Enabled))
            {
                try { await StartAsync(); }
                catch (Exception restartError) { throw new IOException($"{changeError.Message} The bridge also failed to restart: {restartError.Message}"); }
            }
            throw;
        }
        if ((wasRunning || startWhenEnabled) && settings.Accounts.Any(account => account.Enabled)) await StartAsync();
    }

    private async Task ToggleRunningAsync()
    {
        if (Running)
        {
            Notify("Stopping bridge…");
            await StopAsync();
        }
        else
        {
            Notify("Starting bridge…");
            await StartAsync();
        }
        Notify("");
    }

    private async Task StartAsync()
    {
        if (!settings.Accounts.Any(account => account.Enabled)) throw new InvalidOperationException("Enable at least one account first.");
        if (service.Installed)
        {
            await EnsureServiceSupportsConnectionsAsync(settings);
            await WindowsService.StartAsync();
        }
        else
        {
            var worker = await BridgeWorker.StartAsync(AppPaths.CorePath, AppPaths.StateDirectory, lifetime.Token);
            manualWorker = worker;
            _ = ObserveWorkerAsync(worker);
        }
    }

    private async Task EnsureServiceSupportsConnectionsAsync(BridgeSettings proposed)
    {
        RefreshService();
        if (!service.Installed || service.SupportsConnectionSettings || !proposed.Accounts.Any(account => account.Enabled && !account.UseTls))
            return;
        Notify("Updating the installed service to apply the selected connection security…");
        await WindowsService.UpdateAsync();
        RefreshService();
        if (!service.SupportsConnectionSettings)
            throw new InvalidOperationException("The installed service could not be updated to support account connection settings.");
    }

    private async Task ObserveWorkerAsync(BridgeWorker worker)
    {
        var exit = await worker.Completion;
        if (manualWorker != worker) return;
        manualWorker = null;
        await worker.DisposeAsync();
        if (!closing) Notify($"The bridge stopped unexpectedly (exit {exit}).", error: true);
        RefreshControls();
    }

    private async Task StopAsync()
    {
        if (manualWorker is { } worker)
        {
            manualWorker = null;
            await worker.DisposeAsync();
        }
        if (service.Running || service.State == "Starting…") await WindowsService.StopAsync();
        RefreshService();
    }

    private async Task ToggleAutomaticAsync()
    {
        if (service.Automatic)
        {
            await WindowsService.SetAutomaticAsync(false);
            Notify(Running ? "Autostart disabled. The bridge stays running until you stop it."
                : "Autostart disabled. Use Start bridge to run the service manually.");
            return;
        }
        var wasManual = manualWorker is not null;
        if (wasManual) await StopAsync();
        try
        {
            if (!service.Installed) await WindowsService.InstallAsync();
            RefreshService();
            await WindowsService.SetAutomaticAsync(true);
        }
        catch
        {
            if (wasManual && !WindowsService.Query().Installed) await StartAsync();
            throw;
        }
        RefreshService();
        if (!service.Running && settings.Accounts.Any(account => account.Enabled)) await StartAsync();
        Notify("The bridge is set to start at Windows boot, before sign-in.");
    }

    private async Task RemoveServiceAsync()
    {
        if (MessageBox.Show(this, "Remove the Windows service? Your accounts will stay configured for manual use.",
            "Remove service", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
        await WindowsService.RemoveAsync();
        Notify("Windows service removed.");
    }

    private async Task UpdateServiceAsync()
    {
        await WindowsService.UpdateAsync();
        Notify("Windows service updated.");
    }

    private async void ClosePanel(object? sender, FormClosingEventArgs e)
    {
        if (closing) return;
        if (busy)
        {
            e.Cancel = true;
            return;
        }
        poll.Stop();
        lifetime.Cancel();
        closing = true;
        if (manualWorker is not { } worker) return;
        e.Cancel = true;
        manualWorker = null;
        try { await worker.DisposeAsync(); }
        finally { Close(); }
    }

    private void Notify(string message, bool error = false)
    {
        feedback.Text = message;
        feedback.ForeColor = error ? Appearance.Error : Appearance.Muted;
        feedback.Visible = message.Length > 0;
    }

    private static Label Label(string text, int size, bool bold = false, Color? color = null) => new()
    {
        Text = text, AutoSize = true, Font = new("Segoe UI", size, bold ? FontStyle.Bold : FontStyle.Regular),
        ForeColor = color ?? Appearance.Ink, Margin = new Padding(0, 1, 0, 4), MaximumSize = new Size(720, 0)
    };

    private static Button Button(string text, bool primary = false) => new PanelButton(text, primary);

    private static FlowLayoutPanel Row(params Control[] controls)
    {
        var row = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = false, Margin = Padding.Empty };
        row.Controls.AddRange(controls);
        return row;
    }

    private static TableLayoutPanel Card(int rows) => new SurfacePanel
    {
        Dock = DockStyle.Fill, AutoSize = true, ColumnCount = 1, RowCount = rows,
        Padding = new Padding(18, 14, 18, 13), Margin = Padding.Empty
    };

    private static Control AccountPlaceholder()
    {
        var frame = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 3, ColumnCount = 1, BackColor = Appearance.Input };
        frame.RowStyles.Add(new(SizeType.Percent, 50));
        frame.RowStyles.Add(new(SizeType.AutoSize));
        frame.RowStyles.Add(new(SizeType.Percent, 50));
        var copy = new FlowLayoutPanel
        {
            AutoSize = true, FlowDirection = FlowDirection.TopDown, WrapContents = false, Anchor = AnchorStyles.None
        };
        var title = Label("No accounts yet", 14, bold: true);
        title.Anchor = AnchorStyles.None;
        copy.Controls.Add(title);
        copy.Controls.Add(Label("Add an account to get its IMAP and SMTP settings.", 10, color: Appearance.Muted));
        frame.Controls.Add(copy, 0, 1);
        return frame;
    }
}
