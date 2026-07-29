using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using WinCredCollect.Core;

namespace WinCredCollect.Wifi
{
    public sealed class WifiExtractor : IExtractor
    {
        public string Name => "wifi";

        public bool CanRun() => Environment.OSVersion.Platform == PlatformID.Win32NT;

        public ExtractResult Extract()
        {
            var list = new List<object>();
            try
            {
                var profiles = Run("netsh", "wlan show profiles");
                var names = new List<string>();
                foreach (Match m in Regex.Matches(profiles, @":\s*(.+)$", RegexOptions.Multiline))
                {
                    var name = m.Groups[1].Value.Trim();
                    if (!string.IsNullOrEmpty(name) && !name.StartsWith("---") && name.IndexOf("profil", StringComparison.OrdinalIgnoreCase) < 0)
                        names.Add(name);
                }
                // Better parse for "All User Profile"
                names.Clear();
                foreach (var line in profiles.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    if (line.IndexOf(":", StringComparison.Ordinal) < 0) continue;
                    if (line.IndexOf("Profile", StringComparison.OrdinalIgnoreCase) < 0 &&
                        line.IndexOf("配置文件", StringComparison.OrdinalIgnoreCase) < 0) continue;
                    var idx = line.IndexOf(':');
                    var n = line.Substring(idx + 1).Trim();
                    if (!string.IsNullOrEmpty(n)) names.Add(n);
                }

                foreach (var ssid in names)
                {
                    var detail = Run("netsh", "wlan show profile name=\"" + ssid + "\" key=clear");
                    string key = "", auth = "";
                    foreach (var line in detail.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        if (line.IndexOf("Key Content", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            line.IndexOf("关键内容", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            var i = line.IndexOf(':');
                            if (i >= 0) key = line.Substring(i + 1).Trim();
                        }
                        if (line.IndexOf("Authentication", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            line.IndexOf("身份验证", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            var i = line.IndexOf(':');
                            if (i >= 0) auth = line.Substring(i + 1).Trim();
                        }
                    }
                    list.Add(new WifiCredential { Ssid = ssid, AuthType = auth, Password = key });
                }
            }
            catch (Exception ex)
            {
                return ExtractResult.Fail(Name, ex.Message);
            }
            return ExtractResult.Ok(Name, list);
        }

        private static string Run(string file, string args)
        {
            var psi = new ProcessStartInfo
            {
                FileName = file,
                Arguments = args,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.GetEncoding(0)
            };
            using (var p = Process.Start(psi))
            {
                var output = p.StandardOutput.ReadToEnd();
                p.WaitForExit(15000);
                return output;
            }
        }
    }
}
