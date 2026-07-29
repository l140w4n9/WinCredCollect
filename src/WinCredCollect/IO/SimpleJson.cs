using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Web.Script.Serialization;

namespace WinCredCollect.IO
{
    /// <summary>
    /// Minimal JSON helpers on System.Web.Extensions (GAC / net48 built-in). No Newtonsoft.
    /// </summary>
    public static class SimpleJson
    {
        private static readonly JavaScriptSerializer Serializer = new JavaScriptSerializer
        {
            MaxJsonLength = int.MaxValue,
            RecursionLimit = 256
        };

        public static string Serialize(object obj, bool indent = true)
        {
            var json = Serializer.Serialize(obj);
            return indent ? Indent(json) : json;
        }

        public static Dictionary<string, object> ParseObject(string json)
        {
            if (string.IsNullOrWhiteSpace(json)) return null;
            var o = Serializer.DeserializeObject(json);
            return o as Dictionary<string, object>;
        }

        public static string GetString(IDictionary<string, object> obj, string key)
        {
            if (obj == null || !obj.ContainsKey(key) || obj[key] == null) return null;
            return Convert.ToString(obj[key], CultureInfo.InvariantCulture);
        }

        public static Dictionary<string, object> GetObject(IDictionary<string, object> obj, string key)
        {
            if (obj == null || !obj.ContainsKey(key)) return null;
            return obj[key] as Dictionary<string, object>;
        }

        public static ArrayList GetArray(IDictionary<string, object> obj, string key)
        {
            if (obj == null || !obj.ContainsKey(key)) return null;
            return obj[key] as ArrayList;
        }

        public static object Get(IDictionary<string, object> obj, string key)
        {
            if (obj == null || !obj.ContainsKey(key)) return null;
            return obj[key];
        }

        private static string Indent(string json)
        {
            // Lightweight pretty-print
            var sb = new StringBuilder(json.Length + json.Length / 4);
            int depth = 0;
            bool inStr = false;
            for (int i = 0; i < json.Length; i++)
            {
                char c = json[i];
                if (c == '"' && (i == 0 || json[i - 1] != '\\')) inStr = !inStr;
                if (inStr) { sb.Append(c); continue; }
                switch (c)
                {
                    case '{':
                    case '[':
                        sb.Append(c).Append('\n');
                        depth++;
                        sb.Append(' ', depth * 2);
                        break;
                    case '}':
                    case ']':
                        sb.Append('\n');
                        depth--;
                        sb.Append(' ', Math.Max(0, depth) * 2).Append(c);
                        break;
                    case ',':
                        sb.Append(c).Append('\n').Append(' ', depth * 2);
                        break;
                    case ':':
                        sb.Append(": ");
                        break;
                    default:
                        sb.Append(c);
                        break;
                }
            }
            return sb.ToString();
        }
    }
}
