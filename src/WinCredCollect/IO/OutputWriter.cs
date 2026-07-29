using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Text;
using WinCredCollect.Core;

namespace WinCredCollect.IO
{
    public static class OutputWriter
    {
        private static readonly char[] _csvEscapeChars = { ',', '"', '\n', '\r' };
        public static void WriteResults(string outDir, List<ExtractResult> results, string format, bool zip)
        {
            Directory.CreateDirectory(outDir);
            foreach (var r in results)
            {
                if (r == null || !r.Success || r.Items == null || r.Items.Count == 0)
                    continue;

                var safe = Sanitize(r.Module);
                if (string.Equals(format, "csv", StringComparison.OrdinalIgnoreCase))
                    WriteCsv(Path.Combine(outDir, safe + ".csv"), r);
                else
                    WriteJson(Path.Combine(outDir, safe + ".json"), r);
            }

            if (!zip) return;

            var now = DateTime.Now;
            var zipPath = Path.Combine(Directory.GetParent(outDir)?.FullName ?? outDir,
                "WinCredCollect_" + now.ToString("yyyyMMdd_HHmmss") + ".zip");
            if (string.Equals(Path.GetDirectoryName(zipPath), outDir, StringComparison.OrdinalIgnoreCase))
                zipPath = Path.Combine(outDir, "WinCredCollect_" + now.ToString("yyyyMMdd_HHmmss") + ".zip");

            if (File.Exists(zipPath)) File.Delete(zipPath);

            using (var zs = ZipFile.Open(zipPath, ZipArchiveMode.Create))
            {
                foreach (var file in Directory.GetFiles(outDir))
                {
                    if (file.EndsWith(".zip", StringComparison.OrdinalIgnoreCase)) continue;
                    zs.CreateEntryFromFile(file, Path.GetFileName(file), CompressionLevel.Optimal);
                }
            }
            Log.Info("zip written: {0}", zipPath);
        }

        private static void WriteJson(string path, ExtractResult r)
        {
            var payload = new Dictionary<string, object>
            {
                { "module", r.Module },
                { "counts", r.Counts },
                { "items", ToSerializableList(r.Items) }
            };
            File.WriteAllText(path, SimpleJson.Serialize(payload), new UTF8Encoding(false));
        }

        private static List<Dictionary<string, object>> ToSerializableList(List<object> items)
        {
            var list = new List<Dictionary<string, object>>();
            foreach (var item in items)
            {
                if (item == null) continue;
                var dict = new Dictionary<string, object>();
                foreach (var p in item.GetType().GetProperties())
                {
                    var val = p.GetValue(item, null);
                    if (val is DateTime dt)
                        dict[p.Name] = dt.ToString("o");
                    else if (val is DateTime?)
                    {
                        var ndt = (DateTime?)val;
                        dict[p.Name] = ndt.HasValue ? ndt.Value.ToString("o") : null;
                    }
                    else
                        dict[p.Name] = val;
                }
                list.Add(dict);
            }
            return list;
        }

        private static void WriteCsv(string path, ExtractResult r)
        {
            if (r.Items.Count == 0) return;
            var first = r.Items[0];
            var props = first.GetType().GetProperties();
            var sb = new StringBuilder();
            for (int i = 0; i < props.Length; i++)
            {
                if (i > 0) sb.Append(',');
                sb.Append(Escape(props[i].Name));
            }
            sb.AppendLine();
            foreach (var item in r.Items)
            {
                for (int i = 0; i < props.Length; i++)
                {
                    if (i > 0) sb.Append(',');
                    var val = props[i].GetValue(item, null);
                    sb.Append(Escape(val == null ? "" : Convert.ToString(val)));
                }
                sb.AppendLine();
            }
            File.WriteAllText(path, sb.ToString(), new UTF8Encoding(false));
        }

        private static string Escape(string s)
        {
            if (s == null) return "\"\"";
            if (s.IndexOfAny(_csvEscapeChars) >= 0)
                return "\"" + s.Replace("\"", "\"\"") + "\"";
            return s;
        }

        private static string Sanitize(string name)
        {
            foreach (var c in Path.GetInvalidFileNameChars())
                name = name.Replace(c, '_');
            name = name.Replace('.', '_');
            name = name.Trim('_');
            if (string.IsNullOrEmpty(name)) name = "output";
            return name;
        }
    }
}
