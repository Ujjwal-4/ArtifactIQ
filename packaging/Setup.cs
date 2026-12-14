using System;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Windows.Forms;

class Setup {
    [STAThread]
    static int Main(string[] args) {
        bool quiet = Array.IndexOf(args, "/quiet") >= 0;
        string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "ArtifactIQ");
        string staging = null;
        try {
            foreach (string arg in args)
                if (arg.StartsWith("/dir=", StringComparison.OrdinalIgnoreCase))
                    root = Path.GetFullPath(arg.Substring(5));
            if (!Environment.Is64BitOperatingSystem)
                throw new InvalidOperationException("ArtifactIQ requires 64-bit Windows.");
            if (!quiet && MessageBox.Show("Install ArtifactIQ Desktop for this user?\n\n" + root, "ArtifactIQ Setup",
                        MessageBoxButtons.OKCancel, MessageBoxIcon.Question) != DialogResult.OK)
                return 2;
            Directory.CreateDirectory(root);
            string id = typeof(Setup).Module.ModuleVersionId.ToString("N");
            string final = Path.Combine(root, "app-" + id);
            if (!Directory.Exists(final)) {
                staging = Path.Combine(root, "install-" + Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(staging);
                using (var data = Assembly.GetExecutingAssembly().GetManifestResourceStream("app.zip"))
                using (var zip = new ZipArchive(data, ZipArchiveMode.Read)) {
                    foreach (var item in zip.Entries) {
                        string path = Path.GetFullPath(Path.Combine(staging, item.FullName));
                        if (!path.StartsWith(staging + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                            throw new InvalidDataException("Invalid package entry.");
                        Directory.CreateDirectory(Path.GetDirectoryName(path));
                        item.ExtractToFile(path);
                    }
                }
                Directory.Move(staging, final);
                staging = null;
            }
            if (Array.IndexOf(args, "/no-shortcut") < 0) {
                string menu = Environment.GetFolderPath(Environment.SpecialFolder.Programs);
                dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
                dynamic link = shell.CreateShortcut(Path.Combine(menu, "ArtifactIQ Desktop.lnk"));
                link.TargetPath = Path.Combine(final, "ArtifactIQ.exe");
                link.WorkingDirectory = final;
                link.Save();
            }
            if (!quiet) MessageBox.Show("Installation complete. Open ArtifactIQ Desktop from Start.", "ArtifactIQ Setup");
            return 0;
        } catch (Exception error) {
            if (quiet) Console.Error.WriteLine(error.Message);
            else MessageBox.Show(error.Message, "ArtifactIQ installation failed");
            return 1;
        } finally {
            if (staging != null && Directory.Exists(staging)) Directory.Delete(staging, true);
        }
    }
}
