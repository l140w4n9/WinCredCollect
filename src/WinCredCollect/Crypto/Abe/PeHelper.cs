using System;
using System.IO;
using System.Text;

namespace WinCredCollect.Crypto.Abe
{
    /// <summary>Minimal PE32+ export lookup (file offset of named export).</summary>
    public static class PeHelper
    {
        public static uint FindExportFileOffset(byte[] pe, string exportName)
        {
            if (pe == null || pe.Length < 0x40) throw new InvalidDataException("PE too small");
            if (pe[0] != (byte)'M' || pe[1] != (byte)'Z') throw new InvalidDataException("not MZ");

            int eLfanew = BitConverter.ToInt32(pe, 0x3C);
            if (eLfanew <= 0 || eLfanew + 4 > pe.Length) throw new InvalidDataException("bad e_lfanew");
            if (BitConverter.ToUInt32(pe, eLfanew) != 0x00004550) throw new InvalidDataException("not PE");

            ushort magic = BitConverter.ToUInt16(pe, eLfanew + 0x18);
            if (magic != 0x20B) throw new InvalidDataException("expected PE32+");

            ushort optHeaderSize = BitConverter.ToUInt16(pe, eLfanew + 0x14);
            int minSize = eLfanew + 0x18 + optHeaderSize;
            if (minSize > pe.Length || optHeaderSize < 0x70) throw new InvalidDataException("bad optional header");

            uint exportDirRva = BitConverter.ToUInt32(pe, eLfanew + 0x18 + 0x70); // DataDirectory[0]
            uint exportDirSize = BitConverter.ToUInt32(pe, eLfanew + 0x18 + 0x74);
            if (exportDirRva == 0 || exportDirSize == 0) throw new InvalidDataException("no exports");

            ushort numSections = BitConverter.ToUInt16(pe, eLfanew + 6);
            int sectionOffset = eLfanew + 0x18 + optHeaderSize;

            uint exportFileOff = RvaToOffset(pe, sectionOffset, numSections, exportDirRva);

            uint numberOfNames = BitConverter.ToUInt32(pe, (int)exportFileOff + 0x18);
            uint addrOfFunctions = BitConverter.ToUInt32(pe, (int)exportFileOff + 0x1C);
            uint addrOfNames = BitConverter.ToUInt32(pe, (int)exportFileOff + 0x20);
            uint addrOfOrdinals = BitConverter.ToUInt32(pe, (int)exportFileOff + 0x24);

            uint namesOff = RvaToOffset(pe, sectionOffset, numSections, addrOfNames);
            uint ordsOff = RvaToOffset(pe, sectionOffset, numSections, addrOfOrdinals);
            uint funcsOff = RvaToOffset(pe, sectionOffset, numSections, addrOfFunctions);

            var want = Encoding.ASCII.GetBytes(exportName);
            for (uint i = 0; i < numberOfNames; i++)
            {
                uint nameRva = BitConverter.ToUInt32(pe, (int)(namesOff + i * 4));
                uint nameOff = RvaToOffset(pe, sectionOffset, numSections, nameRva);
                if (NameEquals(pe, (int)nameOff, want))
                {
                    ushort ordinal = BitConverter.ToUInt16(pe, (int)(ordsOff + i * 2));
                    uint funcRva = BitConverter.ToUInt32(pe, (int)(funcsOff + (uint)ordinal * 4u));
                    return RvaToOffset(pe, sectionOffset, numSections, funcRva);
                }
            }
            throw new InvalidDataException("export not found: " + exportName);
        }

        private static bool NameEquals(byte[] pe, int off, byte[] want)
        {
            for (int i = 0; i < want.Length; i++)
            {
                if (off + i >= pe.Length || pe[off + i] != want[i]) return false;
            }
            return off + want.Length < pe.Length && pe[off + want.Length] == 0;
        }

        private static uint RvaToOffset(byte[] pe, int sectionOffset, ushort numSections, uint rva)
        {
            for (int i = 0; i < numSections; i++)
            {
                int s = sectionOffset + i * 40;
                uint virtSize = BitConverter.ToUInt32(pe, s + 8);
                uint virtAddr = BitConverter.ToUInt32(pe, s + 12);
                uint rawSize = BitConverter.ToUInt32(pe, s + 16);
                uint rawPtr = BitConverter.ToUInt32(pe, s + 20);
                uint size = Math.Max(virtSize, rawSize);
                if (rva >= virtAddr && rva < virtAddr + size)
                    return rawPtr + (rva - virtAddr);
            }
            throw new InvalidDataException("RVA not in any section: 0x" + rva.ToString("X"));
        }
    }
}
