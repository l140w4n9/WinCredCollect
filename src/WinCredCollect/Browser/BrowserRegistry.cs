using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;

namespace WinCredCollect.Browser
{
    public enum BrowserEngine
    {
        Chromium,
        ChromiumOpera,
        ChromiumYandex,
        Firefox
    }

    public sealed class BrowserConfig
    {
        public string Key { get; set; }
        public string Name { get; set; }
        public BrowserEngine Engine { get; set; }
        public string UserDataDir { get; set; }
        public bool WindowsAbe { get; set; }
        public string ExeName { get; set; }
        public string[] InstallFallbacks { get; set; }
        public AbeKind AbeKind { get; set; }
    }

    public enum AbeKind
    {
        None = 0,
        ChromeBase = 1,
        Edge = 2
    }

    public static class BrowserRegistry
    {
        public static IReadOnlyList<BrowserConfig> All { get; } = Build();

        private static List<BrowserConfig> Build()
        {
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

            return new List<BrowserConfig>
            {
                Chromium("chrome", "Chrome", Path.Combine(local, @"Google\Chrome\User Data"), true, AbeKind.ChromeBase, "chrome.exe",
                    new[]{ @"%ProgramFiles%\Google\Chrome\Application\chrome.exe", @"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe", @"%LocalAppData%\Google\Chrome\Application\chrome.exe" }),
                Chromium("edge", "Edge", Path.Combine(local, @"Microsoft\Edge\User Data"), true, AbeKind.Edge, "msedge.exe",
                    new[]{ @"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe", @"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe" }),
                Chromium("chromium", "Chromium", Path.Combine(local, @"Chromium\User Data"), false, AbeKind.None, "chrome.exe", null),
                Chromium("chrome-beta", "Chrome Beta", Path.Combine(local, @"Google\Chrome Beta\User Data"), true, AbeKind.ChromeBase, "chrome.exe",
                    new[]{ @"%ProgramFiles%\Google\Chrome Beta\Application\chrome.exe", @"%LocalAppData%\Google\Chrome Beta\Application\chrome.exe" }),
                new BrowserConfig { Key="opera", Name="Opera", Engine=BrowserEngine.ChromiumOpera, UserDataDir=Path.Combine(roaming, @"Opera Software\Opera Stable") },
                new BrowserConfig { Key="opera-gx", Name="Opera GX", Engine=BrowserEngine.ChromiumOpera, UserDataDir=Path.Combine(roaming, @"Opera Software\Opera GX Stable") },
                Chromium("vivaldi", "Vivaldi", Path.Combine(local, @"Vivaldi\User Data"), false, AbeKind.None, "vivaldi.exe", null),
                Chromium("coccoc", "CocCoc", Path.Combine(local, @"CocCoc\Browser\User Data"), true, AbeKind.ChromeBase, "browser.exe",
                    new[]{ @"%ProgramFiles%\CocCoc\Browser\Application\browser.exe", @"%LocalAppData%\CocCoc\Browser\Application\browser.exe" }),
                Chromium("brave", "Brave", Path.Combine(local, @"BraveSoftware\Brave-Browser\User Data"), true, AbeKind.ChromeBase, "brave.exe",
                    new[]{ @"%ProgramFiles%\BraveSoftware\Brave-Browser\Application\brave.exe", @"%LocalAppData%\BraveSoftware\Brave-Browser\Application\brave.exe" }),
                new BrowserConfig { Key="yandex", Name="Yandex", Engine=BrowserEngine.ChromiumYandex, UserDataDir=Path.Combine(local, @"Yandex\YandexBrowser\User Data") },
                Chromium("360x", "360ChromeX", Path.Combine(local, @"360ChromeX\Chrome\User Data"), false, AbeKind.None, null, null),
                Chromium("360", "360Chrome", Path.Combine(local, @"360chrome\Chrome\User Data"), false, AbeKind.None, null, null),
                Chromium("qq", "QQBrowser", Path.Combine(local, @"Tencent\QQBrowser\User Data"), false, AbeKind.None, null, null),
                Chromium("dc", "DCBrowser", Path.Combine(local, @"DCBrowser\User Data"), false, AbeKind.None, null, null),
                Chromium("sogou", "SogouExplorer", Path.Combine(local, @"Sogou\SogouExplorer\User Data"), false, AbeKind.None, null, null),
                Chromium("arc", "Arc", Path.Combine(local, @"Packages\TheBrowserCompany.Arc_*\LocalCache\Local\Arc\User Data"), false, AbeKind.None, null, null),
                Chromium("duckduckgo", "DuckDuckGo", Path.Combine(local, @"Packages\DuckDuckGo.DesktopBrowser_*\LocalState\EBWebView"), false, AbeKind.None, null, null),
                // GodInfo extras
                Chromium("torch", "Torch", Path.Combine(local, @"Torch\User Data"), false, AbeKind.None, null, null),
                Chromium("centbrowser", "CentBrowser", Path.Combine(local, @"CentBrowser\User Data"), false, AbeKind.None, null, null),
                Chromium("7star", "7Star", Path.Combine(local, @"7Star\7Star\User Data"), false, AbeKind.None, null, null),
                Chromium("iridium", "Iridium", Path.Combine(local, @"Iridium\User Data"), false, AbeKind.None, null, null),
                Chromium("lenovo", "LenovoBrowser", Path.Combine(local, @"Lenovo\SLBrowser\User Data"), false, AbeKind.None, null, null),
                Chromium("chrome-sxs", "Chrome SxS", Path.Combine(local, @"Google\Chrome SxS\User Data"), false, AbeKind.None, null, null),
                new BrowserConfig { Key="firefox", Name="Firefox", Engine=BrowserEngine.Firefox, UserDataDir=Path.Combine(roaming, @"Mozilla\Firefox\Profiles") },
            };
        }

        private static BrowserConfig Chromium(string key, string name, string dir, bool abe, AbeKind kind, string exe, string[] fallbacks)
        {
            return new BrowserConfig
            {
                Key = key,
                Name = name,
                Engine = BrowserEngine.Chromium,
                UserDataDir = dir,
                WindowsAbe = abe,
                AbeKind = kind,
                ExeName = exe,
                InstallFallbacks = fallbacks
            };
        }

        public static string ResolvePath(string pathWithGlob)
        {
            if (string.IsNullOrEmpty(pathWithGlob)) return null;
            if (pathWithGlob.IndexOf('*') < 0)
                return Directory.Exists(pathWithGlob) ? pathWithGlob : null;

            var parent = Path.GetDirectoryName(pathWithGlob);
            var pattern = Path.GetFileName(pathWithGlob);
            // Handle nested globs like Packages\Foo_*\LocalCache\...
            var parts = pathWithGlob.Split(new[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries);
            string current = Path.GetPathRoot(pathWithGlob) ?? "";
            if (pathWithGlob.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), StringComparison.OrdinalIgnoreCase)
                || pathWithGlob.Contains("Packages"))
            {
                // Walk from LocalApplicationData
                current = "";
                for (int i = 0; i < parts.Length; i++)
                {
                    var part = parts[i];
                    if (part.IndexOf('*') >= 0)
                    {
                        if (string.IsNullOrEmpty(current) || !Directory.Exists(current)) return null;
                        var matches = Directory.GetDirectories(current, part);
                        if (matches.Length == 0) return null;
                        current = matches[0];
                    }
                    else
                    {
                        current = string.IsNullOrEmpty(current) ? part : Path.Combine(current, part);
                        // If first segment is absolute-ish under LocalAppData
                        if (i == 0 && !Path.IsPathRooted(current))
                        {
                            var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                            if (string.Equals(part, "Packages", StringComparison.OrdinalIgnoreCase)
                                || Directory.Exists(Path.Combine(local, part)))
                                current = Path.Combine(local, part);
                        }
                    }
                }
                return Directory.Exists(current) ? current : null;
            }

            if (!Directory.Exists(parent)) return null;
            var dirs = Directory.GetDirectories(parent, pattern);
            return dirs.Length > 0 ? dirs[0] : null;
        }
    }
}
