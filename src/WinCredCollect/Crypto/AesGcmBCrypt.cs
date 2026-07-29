using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using WinCredCollect.Native;

namespace WinCredCollect.Crypto
{
    /// <summary>
    /// AES-GCM via BCrypt (net48 has no System.Security.Cryptography.AesGcm).
    /// </summary>
    public sealed class AesGcmBCrypt
    {
        public byte[] Decrypt(byte[] key, byte[] iv, byte[] aad, byte[] cipherText, byte[] authTag)
        {
            IntPtr hAlg = IntPtr.Zero;
            IntPtr hKey = IntPtr.Zero;
            IntPtr keyDataBuffer = IntPtr.Zero;
            try
            {
                hAlg = OpenAlgorithmProvider();
                keyDataBuffer = ImportKey(hAlg, key, out hKey);
                var authInfo = new BCrypt.BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO(iv, aad, authTag);
                try
                {
                    byte[] ivData = new byte[MaxAuthTagSize(hAlg)];
                    int plainTextSize = 0;

                    uint status = BCrypt.BCryptDecrypt(hKey, cipherText, cipherText.Length, ref authInfo, ivData, ivData.Length, null, 0, ref plainTextSize, 0);
                    if (status != BCrypt.ERROR_SUCCESS)
                        throw new CryptographicException("BCryptDecrypt (size) failed: 0x" + status.ToString("X"));

                    var plainText = new byte[plainTextSize];
                    status = BCrypt.BCryptDecrypt(hKey, cipherText, cipherText.Length, ref authInfo, ivData, ivData.Length, plainText, plainText.Length, ref plainTextSize, 0);
                    if (status == BCrypt.STATUS_AUTH_TAG_MISMATCH)
                        throw new CryptographicException("AES-GCM authentication tag mismatch");
                    if (status != BCrypt.ERROR_SUCCESS)
                        throw new CryptographicException("BCryptDecrypt failed: 0x" + status.ToString("X"));

                    if (plainTextSize != plainText.Length)
                    {
                        var trimmed = new byte[plainTextSize];
                        Buffer.BlockCopy(plainText, 0, trimmed, 0, plainTextSize);
                        return trimmed;
                    }
                    return plainText;
                }
                finally
                {
                    authInfo.Dispose();
                }
            }
            finally
            {
                if (hKey != IntPtr.Zero) BCrypt.BCryptDestroyKey(hKey);
                if (keyDataBuffer != IntPtr.Zero) Marshal.FreeHGlobal(keyDataBuffer);
                if (hAlg != IntPtr.Zero) BCrypt.BCryptCloseAlgorithmProvider(hAlg, 0);
            }
        }

        private static int MaxAuthTagSize(IntPtr hAlg)
        {
            byte[] tagLengthsValue = GetProperty(hAlg, BCrypt.BCRYPT_AUTH_TAG_LENGTH);
            return BitConverter.ToInt32(new[] { tagLengthsValue[4], tagLengthsValue[5], tagLengthsValue[6], tagLengthsValue[7] }, 0);
        }

        private static IntPtr OpenAlgorithmProvider()
        {
            uint status = BCrypt.BCryptOpenAlgorithmProvider(out var hAlg, BCrypt.BCRYPT_AES_ALGORITHM, BCrypt.MS_PRIMITIVE_PROVIDER, 0);
            if (status != BCrypt.ERROR_SUCCESS)
                throw new CryptographicException("BCryptOpenAlgorithmProvider failed: 0x" + status.ToString("X"));

            byte[] chainMode = Encoding.Unicode.GetBytes(BCrypt.BCRYPT_CHAIN_MODE_GCM);
            status = BCrypt.BCryptSetProperty(hAlg, BCrypt.BCRYPT_CHAINING_MODE, chainMode, chainMode.Length, 0);
            if (status != BCrypt.ERROR_SUCCESS)
                throw new CryptographicException("BCryptSetProperty CHAINING_MODE failed: 0x" + status.ToString("X"));
            return hAlg;
        }

        private static IntPtr ImportKey(IntPtr hAlg, byte[] key, out IntPtr hKey)
        {
            byte[] objLength = GetProperty(hAlg, BCrypt.BCRYPT_OBJECT_LENGTH);
            int keyDataSize = BitConverter.ToInt32(objLength, 0);
            IntPtr keyDataBuffer = Marshal.AllocHGlobal(keyDataSize);

            byte[] keyBlob = Concat(
                BCrypt.BCRYPT_KEY_DATA_BLOB_MAGIC,
                BitConverter.GetBytes(0x1),
                BitConverter.GetBytes(key.Length),
                key);

            uint status = BCrypt.BCryptImportKey(hAlg, IntPtr.Zero, BCrypt.BCRYPT_KEY_DATA_BLOB, out hKey, keyDataBuffer, keyDataSize, keyBlob, keyBlob.Length, 0);
            if (status != BCrypt.ERROR_SUCCESS)
            {
                Marshal.FreeHGlobal(keyDataBuffer);
                throw new CryptographicException("BCryptImportKey failed: 0x" + status.ToString("X"));
            }
            return keyDataBuffer;
        }

        private static byte[] GetProperty(IntPtr hAlg, string name)
        {
            int size = 0;
            uint status = BCrypt.BCryptGetProperty(hAlg, name, null, 0, ref size, 0);
            if (status != BCrypt.ERROR_SUCCESS)
                throw new CryptographicException("BCryptGetProperty (size) failed: 0x" + status.ToString("X"));
            byte[] value = new byte[size];
            status = BCrypt.BCryptGetProperty(hAlg, name, value, value.Length, ref size, 0);
            if (status != BCrypt.ERROR_SUCCESS)
                throw new CryptographicException("BCryptGetProperty failed: 0x" + status.ToString("X"));
            return value;
        }

        private static byte[] Concat(params byte[][] arrays)
        {
            int len = 0;
            foreach (var a in arrays) if (a != null) len += a.Length;
            var result = new byte[len];
            int offset = 0;
            foreach (var a in arrays)
            {
                if (a == null) continue;
                Buffer.BlockCopy(a, 0, result, offset, a.Length);
                offset += a.Length;
            }
            return result;
        }
    }
}
