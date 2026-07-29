using System;
using System.Collections.Generic;

namespace WinCredCollect.Core
{
    public interface IExtractor
    {
        string Name { get; }
        bool CanRun();
        ExtractResult Extract();
    }

    public sealed class ExtractResult
    {
        public string Module { get; set; }
        public bool Success { get; set; }
        public string Error { get; set; }
        public List<object> Items { get; set; } = new List<object>();
        public Dictionary<string, int> Counts { get; set; } = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        public static ExtractResult Ok(string module, IEnumerable<object> items, Dictionary<string, int> counts = null)
        {
            var list = new List<object>();
            if (items != null)
            {
                foreach (var i in items) list.Add(i);
            }
            return new ExtractResult
            {
                Module = module,
                Success = true,
                Items = list,
                Counts = counts ?? new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
            };
        }

        public static ExtractResult Fail(string module, string error)
        {
            return new ExtractResult
            {
                Module = module,
                Success = false,
                Error = error
            };
        }
    }

    public sealed class AppCredential
    {
        public string App { get; set; }
        public string Host { get; set; }
        public string Port { get; set; }
        public string User { get; set; }
        public string Secret { get; set; }
        public string Extra { get; set; }
    }

    public sealed class LoginEntry
    {
        public string Browser { get; set; }
        public string Profile { get; set; }
        public string Url { get; set; }
        public string Username { get; set; }
        public string Password { get; set; }
        public DateTime? CreatedAt { get; set; }
    }

    public sealed class CookieEntry
    {
        public string Browser { get; set; }
        public string Profile { get; set; }
        public string Host { get; set; }
        public string Path { get; set; }
        public string Name { get; set; }
        public string Value { get; set; }
        public bool IsSecure { get; set; }
        public bool IsHttpOnly { get; set; }
        public DateTime? ExpireAt { get; set; }
    }

    public sealed class BookmarkEntry
    {
        public string Browser { get; set; }
        public string Profile { get; set; }
        public string Name { get; set; }
        public string Url { get; set; }
        public string Folder { get; set; }
    }

    public sealed class HistoryEntry
    {
        public string Browser { get; set; }
        public string Profile { get; set; }
        public string Url { get; set; }
        public string Title { get; set; }
        public long VisitCount { get; set; }
        public DateTime? LastVisit { get; set; }
    }

    public sealed class WifiCredential
    {
        public string Ssid { get; set; }
        public string AuthType { get; set; }
        public string Password { get; set; }
    }
}
