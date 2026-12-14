using System;
using System.Diagnostics;
using System.IO;
using System.Windows.Forms;

class Launcher {
    [STAThread]
    static int Main() {
        string home = AppDomain.CurrentDomain.BaseDirectory;
        try {
            var start = new ProcessStartInfo(Path.Combine(home, "pythonw.exe"), "-B main.py");
            start.WorkingDirectory = home;
            start.UseShellExecute = false;
            Process.Start(start);
            return 0;
        } catch (Exception error) {
            MessageBox.Show(error.Message, "ArtifactIQ could not start");
            return 1;
        }
    }
}
