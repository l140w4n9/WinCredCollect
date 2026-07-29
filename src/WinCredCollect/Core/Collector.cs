using System;
using System.Collections.Generic;
using System.Linq;

namespace WinCredCollect.Core
{
    public sealed class Collector
    {
        private readonly List<IExtractor> _extractors = new List<IExtractor>();

        public void Register(IExtractor extractor)
        {
            if (extractor == null) throw new ArgumentNullException(nameof(extractor));
            _extractors.Add(extractor);
        }

        public void RegisterRange(IEnumerable<IExtractor> extractors)
        {
            foreach (var e in extractors) Register(e);
        }

        public IReadOnlyList<IExtractor> All => _extractors;

        public List<ExtractResult> Run(IEnumerable<string> names = null)
        {
            HashSet<string> filter = null;
            if (names != null)
            {
                filter = new HashSet<string>(names.Where(n => !string.IsNullOrWhiteSpace(n)), StringComparer.OrdinalIgnoreCase);
            }

            var results = new List<ExtractResult>();
            foreach (var ex in _extractors)
            {
                if (filter != null && filter.Count > 0 && !MatchesFilter(ex.Name, filter))
                    continue;

                try
                {
                    if (!ex.CanRun())
                    {
                        Log.Debug("skip {0}: not present", ex.Name);
                        continue;
                    }

                    Log.Info("[{0}] extracting...", ex.Name);
                    var result = ex.Extract() ?? ExtractResult.Fail(ex.Name, "null result");
                    if (string.IsNullOrEmpty(result.Module)) result.Module = ex.Name;
                    results.Add(result);
                    if (result.Success)
                        Log.Info("[{0}] ok — {1} item(s)", ex.Name, result.Items.Count);
                    else
                        Log.Warn("[{0}] failed: {1}", ex.Name, result.Error);
                }
                catch (Exception exn)
                {
                    Log.Warn("[{0}] exception: {1}", ex.Name, exn.Message);
                    results.Add(ExtractResult.Fail(ex.Name, exn.Message));
                }
            }
            return results;
        }

        private static bool MatchesFilter(string moduleName, HashSet<string> filter)
        {
            if (filter.Contains(moduleName)) return true;
            // allow --name chrome to match browser:chrome
            if (moduleName.StartsWith("browser:", StringComparison.OrdinalIgnoreCase))
            {
                var key = moduleName.Substring("browser:".Length);
                if (filter.Contains(key)) return true;
            }
            return false;
        }
    }

    public static class Log
    {
        public static bool Verbose;

        public static void Info(string fmt, params object[] args) => Write("INFO", fmt, args);
        public static void Warn(string fmt, params object[] args) => Write("WARN", fmt, args);
        public static void Debug(string fmt, params object[] args)
        {
            if (Verbose) Write("DBG", fmt, args);
        }

        private static void Write(string level, string fmt, object[] args)
        {
            var msg = args == null || args.Length == 0 ? fmt : string.Format(fmt, args);
            Console.WriteLine("[{0}] {1}", level, msg);
        }
    }
}
