using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace WinCredCollect.Native
{
    /// <summary>
    /// Read-only process memory helpers (GodInfo NTAPI / Win32 style).
    /// </summary>
    internal static class ProcessMemory
    {
        public const uint ProcessVmRead = 0x0010;
        public const uint ProcessQueryInformation = 0x0400;
        public const uint MemCommit = 0x1000;
        public const uint MemPrivate = 0x20000;
        public const uint PageReadWrite = 0x04;

        [StructLayout(LayoutKind.Sequential)]
        public struct MemoryBasicInformation
        {
            public IntPtr BaseAddress;
            public IntPtr AllocationBase;
            public uint AllocationProtect;
            public IntPtr RegionSize;
            public uint State;
            public uint Protect;
            public uint Type;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, int processId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr baseAddress, byte[] buffer, int size, out int bytesRead);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern int VirtualQueryEx(IntPtr hProcess, IntPtr address, out MemoryBasicInformation mbi, uint length);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        public static Process FindUserProcess(string processName)
        {
            foreach (var p in Process.GetProcessesByName(processName))
            {
                try
                {
                    if (p.SessionId != 0)
                        return p;
                }
                catch
                {
                    // ignore access errors
                }
            }
            return null;
        }

        public static IntPtr Open(int pid)
        {
            var h = OpenProcess(ProcessVmRead | ProcessQueryInformation, false, pid);
            if (h == IntPtr.Zero)
                h = OpenProcess(ProcessVmRead, false, pid);
            return h;
        }

        public static void Close(IntPtr h)
        {
            if (h != IntPtr.Zero)
                CloseHandle(h);
        }

        public static int FindBytes(byte[] buffer, byte[] pattern, int startIndex = 0)
        {
            if (buffer == null || pattern == null || pattern.Length == 0) return -1;
            for (int i = startIndex; i <= buffer.Length - pattern.Length; i++)
            {
                bool ok = true;
                for (int j = 0; j < pattern.Length; j++)
                {
                    if (buffer[i + j] != pattern[j]) { ok = false; break; }
                }
                if (ok) return i;
            }
            return -1;
        }

        /// <summary>
        /// Enumerate MEM_COMMIT + PAGE_READWRITE regions (optionally MEM_PRIVATE only).
        /// </summary>
        public static IEnumerable<(IntPtr Base, byte[] Data)> ReadWritableRegions(IntPtr processHandle, bool privateOnly = true, int maxRegionMb = 100)
        {
            var address = IntPtr.Zero;
            long maxBytes = (long)maxRegionMb * 1024 * 1024;
            while (true)
            {
                MemoryBasicInformation mbi;
                if (VirtualQueryEx(processHandle, address, out mbi, (uint)Marshal.SizeOf(typeof(MemoryBasicInformation))) == 0)
                    yield break;

                long regionSize = mbi.RegionSize.ToInt64();
                if (regionSize <= 0)
                    yield break;

                bool match = mbi.State == MemCommit && mbi.Protect == PageReadWrite;
                if (privateOnly)
                    match = match && mbi.Type == MemPrivate;

                if (match && regionSize <= maxBytes && regionSize <= int.MaxValue)
                {
                    var buffer = new byte[(int)regionSize];
                    int read;
                    if (ReadProcessMemory(processHandle, mbi.BaseAddress, buffer, buffer.Length, out read) && read > 0)
                    {
                        if (read < buffer.Length)
                        {
                            var trim = new byte[read];
                            Buffer.BlockCopy(buffer, 0, trim, 0, read);
                            yield return (mbi.BaseAddress, trim);
                        }
                        else
                            yield return (mbi.BaseAddress, buffer);
                    }
                }

                long next = mbi.BaseAddress.ToInt64() + regionSize;
                if (next <= mbi.BaseAddress.ToInt64())
                    yield break;
                address = new IntPtr(next);
            }
        }

        public static bool TryRead(IntPtr processHandle, IntPtr address, byte[] buffer, out int bytesRead)
        {
            return ReadProcessMemory(processHandle, address, buffer, buffer.Length, out bytesRead) && bytesRead > 0;
        }

        public static List<string> ExtractAsciiStrings(byte[] buffer, int minLength = 5)
        {
            var list = new List<string>();
            int start = -1;
            for (int i = 0; i < buffer.Length; i++)
            {
                if (buffer[i] >= 32 && buffer[i] <= 126)
                {
                    if (start < 0) start = i;
                }
                else if (start >= 0)
                {
                    int len = i - start;
                    if (len >= minLength)
                        list.Add(Encoding.ASCII.GetString(buffer, start, len));
                    start = -1;
                }
            }
            if (start >= 0 && buffer.Length - start >= minLength)
                list.Add(Encoding.ASCII.GetString(buffer, start, buffer.Length - start));
            return list;
        }

        public static string TryGetMainModulePath(Process process)
        {
            try { return process.MainModule?.FileName; }
            catch { return null; }
        }
    }
}
