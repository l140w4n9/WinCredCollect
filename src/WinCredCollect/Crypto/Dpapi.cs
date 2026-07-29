using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace WinCredCollect.Crypto
{
    public static class Dpapi
    {
        public static byte[] Unprotect(byte[] data, byte[] entropy = null)
        {
            if (data == null || data.Length == 0) return null;
            try
            {
                return ProtectedData.Unprotect(data, entropy, DataProtectionScope.CurrentUser);
            }
            catch (CryptographicException)
            {
                try
                {
                    return ProtectedData.Unprotect(data, entropy, DataProtectionScope.LocalMachine);
                }
                catch
                {
                    return null;
                }
            }
        }

        // Low-level CryptUnprotectData for SYSTEM / impersonation scenarios.
        public static byte[] CryptUnprotect(byte[] encryptedBytes)
        {
            if (encryptedBytes == null || encryptedBytes.Length == 0) return null;

            var input = new DATA_BLOB();
            var output = new DATA_BLOB();
            input.pbData = Marshal.AllocHGlobal(encryptedBytes.Length);
            input.cbData = encryptedBytes.Length;
            Marshal.Copy(encryptedBytes, 0, input.pbData, encryptedBytes.Length);
            try
            {
                if (!CryptUnprotectData(ref input, null, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 0, ref output))
                    return null;
                var result = new byte[output.cbData];
                Marshal.Copy(output.pbData, result, 0, output.cbData);
                return result;
            }
            finally
            {
                if (input.pbData != IntPtr.Zero) Marshal.FreeHGlobal(input.pbData);
                if (output.pbData != IntPtr.Zero) Marshal.FreeHGlobal(output.pbData);
            }
        }

        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CryptUnprotectData(
            ref DATA_BLOB pDataIn,
            string szDataDescr,
            IntPtr pOptionalEntropy,
            IntPtr pvReserved,
            IntPtr pPromptStruct,
            int dwFlags,
            ref DATA_BLOB pDataOut);

        [StructLayout(LayoutKind.Sequential)]
        private struct DATA_BLOB
        {
            public int cbData;
            public IntPtr pbData;
        }
    }
}
