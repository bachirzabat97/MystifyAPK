using System;using System.IO;using System.Linq;using System.Text;using System.Security.Cryptography;using System.Windows.Forms;using System.Drawing;
class App {
  static string KeyFile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "MystifyLicense", "private.key");
  static CngKey Load() {
    if (File.Exists(KeyFile)) return CngKey.Import(Convert.FromBase64String(File.ReadAllText(KeyFile)), CngKeyBlobFormat.EccPrivateBlob);
    var p = new CngKeyCreationParameters { ExportPolicy = CngExportPolicies.AllowPlaintextExport };
    var k = CngKey.Create(CngAlgorithm.ECDsaP256, null, p);
    Directory.CreateDirectory(Path.GetDirectoryName(KeyFile));
    File.WriteAllText(KeyFile, Convert.ToBase64String(k.Export(CngKeyBlobFormat.EccPrivateBlob)));
    return k;
  }
  [STAThread] static void Main() {
    var key = Load();
    var f = new Form { Text = "Mystify License Generator", ClientSize = new Size(440, 330) };
    var id = new TextBox { Left = 20, Top = 40, Width = 400 };
    var n = new NumericUpDown { Left = 20, Top = 100, Width = 80, Minimum = 1, Maximum = 999, Value = 1 };
    var unit = new ComboBox { Left = 110, Top = 100, Width = 100, DropDownStyle = ComboBoxStyle.DropDownList };
    unit.Items.AddRange(new object[] { "months", "days" }); unit.SelectedIndex = 0;
    var make = new Button { Text = "Generate and copy", Left = 230, Top = 98, Width = 190 };
    var output = new TextBox { Left = 20, Top = 140, Width = 400, Height = 80, Multiline = true, ReadOnly = true };
    var info = new Label { Left = 20, Top = 230, Width = 400, Height = 30 };
    var pub = new Button { Text = "Copy app key (one time setup)", Left = 20, Top = 275, Width = 400 };
    make.Click += (s, e) => {
      var device = id.Text.Trim().ToUpperInvariant();
      if (device.Length != 19) { MessageBox.Show("Paste the phone ID (XXXX-XXXX-XXXX-XXXX)."); return; }
      var end = unit.SelectedIndex == 0 ? DateTime.UtcNow.AddMonths((int)n.Value) : DateTime.UtcNow.AddDays((int)n.Value);
      var t = BitConverter.GetBytes((uint)(end - new DateTime(1970, 1, 1)).TotalSeconds); Array.Reverse(t);
      using (var ec = new ECDsaCng(key)) {
        ec.HashAlgorithm = CngAlgorithm.Sha256;
        var sig = ec.SignData(Encoding.ASCII.GetBytes(device).Concat(t).ToArray());
        output.Text = Convert.ToBase64String(t.Concat(sig).ToArray()).Replace('+', '-').Replace('/', '_');
      }
      Clipboard.SetText(output.Text);
      info.Text = "Copied. Ends on " + end.ToLocalTime().ToString("yyyy-MM-dd HH:mm");
    };
    pub.Click += (s, e) => {
      var blob = key.Export(CngKeyBlobFormat.EccPublicBlob);
      Clipboard.SetText("const val LICENSE_PUBLIC_KEY = \"" + Convert.ToBase64String(blob.Skip(8).ToArray()) + "\"");
      info.Text = "Copied. Paste it into LicenseKey.kt on GitHub.";
    };
    f.Controls.AddRange(new Control[] { new Label { Text = "Phone ID", Left = 20, Top = 18 }, id, new Label { Text = "Duration", Left = 20, Top = 78 }, n, unit, make, output, info, pub });
    Application.Run(f);
  }
}
