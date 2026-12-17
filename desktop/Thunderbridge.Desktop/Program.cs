namespace Thunderbridge.Desktop;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Length != 0) return WindowsService.Dispatch(args);

        ApplicationConfiguration.Initialize();
        try
        {
            using var instance = new Mutex(true, @"Global\Thunderbridge.Panel." + AppPaths.UserSid, out bool first);
            if (!first)
            {
                MessageBox.Show("The Thunderbridge panel is already open for this Windows account.", "Thunderbridge");
                return 0;
            }
            AppPaths.PrepareState();
            Application.Run(new Dashboard(new SettingsStore(AppPaths.StateDirectory)));
            return 0;
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, "Thunderbridge", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }
}
