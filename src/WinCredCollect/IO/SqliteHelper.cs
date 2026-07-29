using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace WinCredCollect.IO
{
    /// <summary>
    /// Pure managed SQLite reader (Quasar / GodInfo SQLiteHandler style).
    /// No native DLL — works on Win7+. Read-only; simple tables only (no JOIN/SQL engine).
    /// </summary>
    public sealed class SqliteHandler
    {
        private readonly byte[] _db;
        private readonly ulong _encoding;
        private readonly uint _pageSize;
        private readonly byte[] _typeSize = { 0, 1, 2, 3, 4, 6, 8, 8, 0, 0 };
        private string[] _fieldNames = new string[0];
        private MasterEntry[] _master;
        private TableEntry[] _rows;

        public SqliteHandler(string path)
        {
            if (!File.Exists(path))
                throw new FileNotFoundException(path);
            _db = File.ReadAllBytes(path);
            if (_db.Length < 100 || Encoding.ASCII.GetString(_db, 0, 15) != "SQLite format 3")
                throw new InvalidDataException("Not a valid SQLite 3 database");

            // Auto-vacuum: GodInfo rejects; we warn but continue for Chrome DBs that may set the flag.
            _pageSize = (uint)ReadUInt(0x10, 2);
            if (_pageSize == 1) _pageSize = 65536;
            _encoding = ReadUInt(0x38, 4);
            if (_encoding == 0) _encoding = 1;
            ReadMasterTable(100);
        }

        public string[] FieldNames => _fieldNames;
        public int RowCount => _rows == null ? 0 : _rows.Length;

        public bool ReadTable(string tableName)
        {
            int idx = -1;
            for (int i = 0; i < _master.Length; i++)
            {
                if (string.Equals(_master[i].ItemName, tableName, StringComparison.OrdinalIgnoreCase)
                    && string.Equals(_master[i].ItemType, "table", StringComparison.OrdinalIgnoreCase))
                {
                    idx = i;
                    break;
                }
            }
            if (idx < 0) return false;

            var sql = _master[idx].Sql;
            int lp = sql.IndexOf('(');
            if (lp < 0) return false;
            var cols = sql.Substring(lp + 1).Split(',');
            var names = new List<string>();
            foreach (var raw in cols)
            {
                var c = raw.TrimStart();
                if (c.StartsWith("UNIQUE", StringComparison.OrdinalIgnoreCase)
                    || c.StartsWith("PRIMARY", StringComparison.OrdinalIgnoreCase)
                    || c.StartsWith("CONSTRAINT", StringComparison.OrdinalIgnoreCase)
                    || c.StartsWith("CHECK", StringComparison.OrdinalIgnoreCase)
                    || c.StartsWith("FOREIGN", StringComparison.OrdinalIgnoreCase))
                    break;
                int sp = c.IndexOfAny(new[] { ' ', '\t', '\r', '\n' });
                var name = sp > 0 ? c.Substring(0, sp) : c.TrimEnd(')', ' ');
                name = name.Trim('"', '\'', '`', '[', ']');
                if (name.Length == 0) continue;
                names.Add(name);
            }
            _fieldNames = names.ToArray();
            _rows = null;
            return ReadTableFromOffset((ulong)((_master[idx].RootNum - 1) * _pageSize));
        }

        public string GetString(int row, int field)
        {
            if (_rows == null || row < 0 || row >= _rows.Length) return null;
            if (field < 0 || field >= _rows[row].Text.Length) return null;
            return _rows[row].Text[field];
        }

        public string GetString(int row, string field)
        {
            int i = IndexOfField(field);
            return i < 0 ? null : GetString(row, i);
        }

        public byte[] GetBlob(int row, int field)
        {
            if (_rows == null || row < 0 || row >= _rows.Length) return null;
            if (field < 0 || field >= _rows[row].Blob.Length) return null;
            return _rows[row].Blob[field];
        }

        public byte[] GetBlob(int row, string field)
        {
            int i = IndexOfField(field);
            return i < 0 ? null : GetBlob(row, i);
        }

        public long GetInt64(int row, int field)
        {
            var s = GetString(row, field);
            if (string.IsNullOrEmpty(s)) return 0;
            long v;
            return long.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out v) ? v : 0;
        }

        public bool IsNull(int row, int field)
        {
            if (_rows == null || row < 0 || row >= _rows.Length) return true;
            if (field < 0 || field >= _rows[row].Text.Length) return true;
            return _rows[row].Text[field] == null && _rows[row].Blob[field] == null;
        }

        private int IndexOfField(string field)
        {
            for (int i = 0; i < _fieldNames.Length; i++)
                if (string.Equals(_fieldNames[i], field, StringComparison.OrdinalIgnoreCase))
                    return i;
            return -1;
        }

        private ulong ReadUInt(int start, int size)
        {
            if (size <= 0 || size > 8 || start + size > _db.Length) return 0;
            ulong n = 0;
            for (int i = 0; i < size; i++)
                n = (n << 8) | _db[start + i];
            return n;
        }

        private int Gvl(int start)
        {
            if (start >= _db.Length) return 0;
            for (int i = start; i <= start + 8 && i < _db.Length; i++)
                if ((_db[i] & 0x80) != 0x80) return i;
            return start + 8;
        }

        private long Cvl(int start, int end)
        {
            end++;
            var buf = new byte[8];
            int len = end - start;
            if (len == 0 || len > 9) return 0;
            if (len == 1)
            {
                buf[0] = (byte)(_db[start] & 0x7f);
                return BitConverter.ToInt64(buf, 0);
            }
            bool nine = len == 9;
            int bit = 1, left = 7, idx = 0;
            if (nine)
            {
                buf[0] = _db[end - 1];
                end--;
                idx = 1;
            }
            for (int i = end - 1; i >= start; i--)
            {
                if (i - 1 >= start)
                {
                    buf[idx] = (byte)(((_db[i] >> ((bit - 1) & 7)) & (0xff >> bit)) | (_db[i - 1] << (left & 7)));
                    bit++; idx++; left--;
                }
                else if (!nine)
                    buf[idx] = (byte)((_db[i] >> ((bit - 1) & 7)) & (0xff >> bit));
            }
            return BitConverter.ToInt64(buf, 0);
        }

        private static bool Odd(long v) => (v & 1L) == 1L;

        private string DecodeText(int offset, int size)
        {
            if (size <= 0 || offset < 0 || (long)offset + size > _db.Length) return "";
            if (_encoding == 1) return Encoding.UTF8.GetString(_db, offset, size);
            if (_encoding == 2) return Encoding.Unicode.GetString(_db, offset, size);
            if (_encoding == 3) return Encoding.BigEndianUnicode.GetString(_db, offset, size);
            return Encoding.UTF8.GetString(_db, offset, size);
        }

        private void ReadMasterTable(ulong offset)
        {
            if (offset >= (ulong)_db.Length) return;
            byte flag = _db[(int)offset];
            if (flag == 13)
            {
                ushort cells = (ushort)(ReadUInt((int)offset + 3, 2) - 1);
                int baseLen = _master == null ? 0 : _master.Length;
                Array.Resize(ref _master, baseLen + cells + 1);
                for (int i = 0; i <= cells; i++)
                {
                    ulong ptr = ReadUInt((int)offset + 8 + i * 2, 2);
                    // Page-1 btree header is at 100, but cell pointers are still
                    // relative to the page start (file offset 0).
                    if (offset != 100) ptr += offset;
                    int end = Gvl((int)ptr);
                    Cvl((int)ptr, end);
                    int n6 = Gvl((int)(ptr + (ulong)(end - (int)ptr) + 1));
                    long rowId = Cvl((int)(ptr + (ulong)(end - (int)ptr) + 1), n6);
                    ptr = (ulong)((long)ptr + (n6 - (int)ptr) + 1);
                    end = Gvl((int)ptr);
                    n6 = end;
                    long headerSize = Cvl((int)ptr, end);
                    var sizes = new long[5];
                    for (int j = 0; j <= 4; j++)
                    {
                        end = n6 + 1;
                        n6 = Gvl(end);
                        sizes[j] = Cvl(end, n6);
                        if (sizes[j] > 9)
                            sizes[j] = Odd(sizes[j]) ? (sizes[j] - 13) / 2 : (sizes[j] - 12) / 2;
                        else
                            sizes[j] = _typeSize[(int)sizes[j]];
                    }
                    int baseOff = (int)(ptr + (ulong)headerSize);
                    var e = new MasterEntry
                    {
                        RowId = rowId,
                        ItemType = DecodeText(baseOff, (int)sizes[0]),
                        ItemName = DecodeText(baseOff + (int)sizes[0], (int)sizes[1]),
                        RootNum = (long)ReadUInt(baseOff + (int)sizes[0] + (int)sizes[1] + (int)sizes[2], (int)sizes[3]),
                        Sql = DecodeText(baseOff + (int)sizes[0] + (int)sizes[1] + (int)sizes[2] + (int)sizes[3], (int)sizes[4])
                    };
                    _master[baseLen + i] = e;
                }
            }
            else if (flag == 5)
            {
                ushort cells = (ushort)(ReadUInt((int)offset + 3, 2) - 1);
                for (int j = 0; j <= cells; j++)
                {
                    ushort start = (ushort)ReadUInt((int)offset + 12 + j * 2, 2);
                    ulong child = offset == 100
                        ? (ReadUInt(start, 4) - 1) * _pageSize
                        : (ReadUInt((int)(offset + start), 4) - 1) * _pageSize;
                    ReadMasterTable(child);
                }
                ReadMasterTable((ReadUInt((int)offset + 8, 4) - 1) * _pageSize);
            }
        }

        private bool ReadTableFromOffset(ulong offset)
        {
            if (offset >= (ulong)_db.Length) return true;
            byte flag = _db[(int)offset];
            if (flag == 13)
            {
                int cells = (int)(ReadUInt((int)offset + 3, 2) - 1);
                int baseLen = _rows == null ? 0 : _rows.Length;
                Array.Resize(ref _rows, baseLen + cells + 1);
                for (int i = 0; i <= cells; i++)
                {
                    ulong ptr = ReadUInt((int)offset + 8 + i * 2, 2);
                    if (offset != 100) ptr += offset;
                    int end = Gvl((int)ptr);
                    Cvl((int)ptr, end);
                    int n8 = Gvl((int)(ptr + (ulong)(end - (int)ptr) + 1));
                    long rowId = Cvl((int)(ptr + (ulong)(end - (int)ptr) + 1), n8);
                    ptr = (ulong)((long)ptr + (n8 - (int)ptr) + 1);
                    end = Gvl((int)ptr);
                    n8 = end;
                    long headerSize = Cvl((int)ptr, end);

                    var fields = new List<FieldInfo>();
                    long used = (end - (int)ptr) + 1;
                    while (used < headerSize)
                    {
                        end = n8 + 1;
                        n8 = Gvl(end);
                        long type = Cvl(end, n8);
                        long size;
                        if (type > 9)
                            size = Odd(type) ? (type - 13) / 2 : (type - 12) / 2;
                        else
                            size = _typeSize[(int)type];
                        fields.Add(new FieldInfo { Type = type, Size = size });
                        used += (n8 - end) + 1;
                    }

                    var text = new string[fields.Count];
                    var blob = new byte[fields.Count][];
                    int dataOff = 0;
                    int payload = (int)(ptr + (ulong)headerSize);
                    for (int k = 0; k < fields.Count; k++)
                    {
                        int t = payload + dataOff;
                        long ty = fields[k].Type;
                        int sz = (int)fields[k].Size;
                        if (ty > 9)
                        {
                            if (Odd(ty))
                            {
                                text[k] = DecodeText(t, sz);
                                blob[k] = sz > 0 && (long)t + sz <= _db.Length ? Slice(t, sz) : new byte[0];
                            }
                            else
                            {
                                blob[k] = sz > 0 && (long)t + sz <= _db.Length ? Slice(t, sz) : new byte[0];
                                text[k] = null; // blob
                            }
                        }
                        else if (ty == 0)
                        {
                            text[k] = null;
                            blob[k] = null;
                        }
                        else
                        {
                            long iv = (long)ReadUInt(t, sz);
                            text[k] = iv.ToString(CultureInfo.InvariantCulture);
                            blob[k] = null;
                        }
                        dataOff += sz;
                    }
                    _rows[baseLen + i] = new TableEntry { RowId = rowId, Text = text, Blob = blob };
                }
            }
            else if (flag == 5)
            {
                ushort cells = (ushort)(ReadUInt((int)offset + 3, 2) - 1);
                for (int m = 0; m <= cells; m++)
                {
                    ushort num13 = (ushort)ReadUInt((int)offset + 12 + m * 2, 2);
                    ReadTableFromOffset((ReadUInt((int)(offset + num13), 4) - 1) * _pageSize);
                }
                ReadTableFromOffset((ReadUInt((int)offset + 8, 4) - 1) * _pageSize);
            }
            return true;
        }

        private byte[] Slice(int offset, int size)
        {
            if (size <= 0 || offset < 0 || (long)offset + size > _db.Length)
                return new byte[0];
            var b = new byte[size];
            Buffer.BlockCopy(_db, offset, b, 0, size);
            return b;
        }

        private struct FieldInfo { public long Type; public long Size; }
        private struct MasterEntry
        {
            public long RowId;
            public string ItemType;
            public string ItemName;
            public long RootNum;
            public string Sql;
        }
        private struct TableEntry
        {
            public long RowId;
            public string[] Text;
            public byte[][] Blob;
        }
    }

    /// <summary>
    /// Compatibility facade: parses simple SELECT ... FROM table and maps rows.
    /// </summary>
    public static class SqliteHelper
    {
        public interface IRow
        {
            bool IsDBNull(int i);
            string GetString(int i);
            object GetValue(int i);
            byte[] GetBytes(int i);
        }

        public static List<T> Query<T>(string dbPath, string sql, Func<IRow, T> map)
        {
            var list = new List<T>();
            if (string.IsNullOrEmpty(dbPath) || !File.Exists(dbPath))
                return list;

            var parsed = ParseSelect(sql);
            if (parsed == null)
                throw new NotSupportedException("Unsupported SQL (need simple SELECT cols FROM table): " + sql);

            var db = new SqliteHandler(dbPath);
            if (!db.ReadTable(parsed.Table))
                return list;

            var colIndex = new int[parsed.Columns.Length];
            for (int c = 0; c < parsed.Columns.Length; c++)
            {
                colIndex[c] = -1;
                if (parsed.Columns[c] == "*")
                {
                    // expand later
                    continue;
                }
                for (int f = 0; f < db.FieldNames.Length; f++)
                {
                    if (string.Equals(db.FieldNames[f], parsed.Columns[c], StringComparison.OrdinalIgnoreCase))
                    {
                        colIndex[c] = f;
                        break;
                    }
                }
            }

            // SELECT * → all fields in order
            if (parsed.Columns.Length == 1 && parsed.Columns[0] == "*")
            {
                colIndex = new int[db.FieldNames.Length];
                for (int i = 0; i < colIndex.Length; i++) colIndex[i] = i;
            }

            var rows = new List<Row>();
            for (int r = 0; r < db.RowCount; r++)
            {
                if (!MatchWhere(db, r, parsed))
                    continue;
                rows.Add(new Row(db, r, colIndex));
            }

            if (!string.IsNullOrEmpty(parsed.OrderBy))
            {
                int orderField = -1;
                for (int f = 0; f < db.FieldNames.Length; f++)
                    if (string.Equals(db.FieldNames[f], parsed.OrderBy, StringComparison.OrdinalIgnoreCase))
                    { orderField = f; break; }
                if (orderField >= 0)
                {
                    rows.Sort((a, b) =>
                    {
                        var sa = db.GetString(a.SourceRow, orderField);
                        var sb = db.GetString(b.SourceRow, orderField);
                        long va, vb;
                        bool na = long.TryParse(sa, NumberStyles.Integer, CultureInfo.InvariantCulture, out va);
                        bool nb = long.TryParse(sb, NumberStyles.Integer, CultureInfo.InvariantCulture, out vb);
                        int cmp;
                        if (na && nb)
                            cmp = va.CompareTo(vb);
                        else
                            cmp = string.Compare(sa, sb, StringComparison.Ordinal);
                        return parsed.OrderDesc ? -cmp : cmp;
                    });
                }
            }

            if (parsed.Limit > 0 && rows.Count > parsed.Limit)
                rows = rows.GetRange(0, parsed.Limit);

            foreach (var row in rows)
            {
                try { list.Add(map(row)); }
                catch { /* skip */ }
            }
            return list;
        }

        public static byte[] GetBytes(IRow r, int i) => r.GetBytes(i);

        private static bool MatchWhere(SqliteHandler db, int row, SelectParsed p)
        {
            if (string.IsNullOrEmpty(p.WhereColumn)) return true;
            int fi = -1;
            for (int f = 0; f < db.FieldNames.Length; f++)
                if (string.Equals(db.FieldNames[f], p.WhereColumn, StringComparison.OrdinalIgnoreCase))
                { fi = f; break; }
            if (fi < 0) return true;

            if (p.WhereIsNotNull)
                return !db.IsNull(row, fi);

            var val = db.GetString(row, fi) ?? "";
            return string.Equals(val, p.WhereValue, StringComparison.Ordinal);
        }

        private sealed class SelectParsed
        {
            public string[] Columns;
            public string Table;
            public string WhereColumn;
            public string WhereValue;
            public bool WhereIsNotNull;
            public string OrderBy;
            public bool OrderDesc;
            public int Limit;
        }

        private static SelectParsed ParseSelect(string sql)
        {
            if (string.IsNullOrWhiteSpace(sql)) return null;
            // Strip JOIN queries — not supported
            if (Regex.IsMatch(sql, @"\bJOIN\b", RegexOptions.IgnoreCase))
                return null;

            var m = Regex.Match(sql,
                @"SELECT\s+(?<cols>.+?)\s+FROM\s+(?<table>[A-Za-z_][A-Za-z0-9_]*)",
                RegexOptions.IgnoreCase | RegexOptions.Singleline);
            if (!m.Success) return null;

            var p = new SelectParsed
            {
                Table = m.Groups["table"].Value,
                Columns = SplitColumns(m.Groups["cols"].Value)
            };

            var where = Regex.Match(sql,
                @"WHERE\s+(?<col>[A-Za-z_][A-Za-z0-9_]*)\s+(?:IS\s+NOT\s+NULL|=\s*'([^']*)'|" + "\"([^\"]*)\")",
                RegexOptions.IgnoreCase);
            // Simpler WHERE patterns
            var whereNotNull = Regex.Match(sql, @"WHERE\s+([A-Za-z_][A-Za-z0-9_]*)\s+IS\s+NOT\s+NULL", RegexOptions.IgnoreCase);
            if (whereNotNull.Success)
            {
                p.WhereColumn = whereNotNull.Groups[1].Value;
                p.WhereIsNotNull = true;
            }
            else
            {
                var whereEq = Regex.Match(sql, @"WHERE\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*'([^']*)'", RegexOptions.IgnoreCase);
                if (whereEq.Success)
                {
                    p.WhereColumn = whereEq.Groups[1].Value;
                    p.WhereValue = whereEq.Groups[2].Value;
                }
                else
                {
                    var whereNum = Regex.Match(sql, @"WHERE\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(-?\d+)", RegexOptions.IgnoreCase);
                    if (whereNum.Success)
                    {
                        p.WhereColumn = whereNum.Groups[1].Value;
                        p.WhereValue = whereNum.Groups[2].Value;
                    }
                }
            }

            var order = Regex.Match(sql, @"ORDER\s+BY\s+([A-Za-z_][A-Za-z0-9_]*)\s*(DESC|ASC)?", RegexOptions.IgnoreCase);
            if (order.Success)
            {
                p.OrderBy = order.Groups[1].Value;
                p.OrderDesc = string.Equals(order.Groups[2].Value, "DESC", StringComparison.OrdinalIgnoreCase);
            }

            var lim = Regex.Match(sql, @"LIMIT\s+(\d+)", RegexOptions.IgnoreCase);
            if (lim.Success) p.Limit = int.Parse(lim.Groups[1].Value);

            return p;
        }

        private static string[] SplitColumns(string cols)
        {
            var parts = cols.Split(',');
            var list = new List<string>();
            foreach (var p in parts)
            {
                var c = p.Trim();
                // strip aliases: "url AS u" / table.col
                int asIdx = c.IndexOf(" AS ", StringComparison.OrdinalIgnoreCase);
                if (asIdx > 0) c = c.Substring(0, asIdx).Trim();
                int dot = c.LastIndexOf('.');
                if (dot >= 0) c = c.Substring(dot + 1);
                c = c.Trim('"', '\'', '`', '[', ']');
                if (c.Length > 0) list.Add(c);
            }
            return list.ToArray();
        }

        private sealed class Row : IRow
        {
            private readonly SqliteHandler _db;
            private readonly int _row;
            private readonly int[] _cols;
            public int SourceRow => _row;

            public Row(SqliteHandler db, int row, int[] cols)
            {
                _db = db;
                _row = row;
                _cols = cols;
            }

            private int F(int i) => (i < 0 || i >= _cols.Length) ? -1 : _cols[i];

            public bool IsDBNull(int i)
            {
                int f = F(i);
                return f < 0 || _db.IsNull(_row, f);
            }

            public string GetString(int i)
            {
                int f = F(i);
                if (f < 0) return null;
                var blob = _db.GetBlob(_row, f);
                var text = _db.GetString(_row, f);
                if (text != null) return text;
                if (blob != null) return Encoding.UTF8.GetString(blob);
                return null;
            }

            public object GetValue(int i)
            {
                int f = F(i);
                if (f < 0 || _db.IsNull(_row, f)) return null;
                var s = _db.GetString(_row, f);
                if (s != null)
                {
                    long v;
                    if (long.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out v))
                        return v;
                    return s;
                }
                return _db.GetBlob(_row, f);
            }

            public byte[] GetBytes(int i)
            {
                int f = F(i);
                if (f < 0) return null;
                var blob = _db.GetBlob(_row, f);
                if (blob != null) return blob;
                var s = _db.GetString(_row, f);
                return s == null ? null : Encoding.UTF8.GetBytes(s);
            }
        }
    }
}
