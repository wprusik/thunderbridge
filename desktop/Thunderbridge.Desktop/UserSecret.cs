using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Thunderbridge.Desktop;

internal static class UserSecret
{
    internal static string Protect(string text)
    {
        var plaintext = Encoding.UTF8.GetBytes(text);
        try { return Convert.ToBase64String(Transform(plaintext, protect: true)); }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }

    internal static string Unprotect(string ciphertext)
    {
        var plaintext = Transform(Convert.FromBase64String(ciphertext), protect: false);
        try { return Encoding.UTF8.GetString(plaintext); }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }

    private static byte[] Transform(byte[] input, bool protect)
    {
        const uint uiForbidden = 1;
        var pin = GCHandle.Alloc(input, GCHandleType.Pinned);
        DataBlob output = default;
        try
        {
            var data = new DataBlob { Size = input.Length, Data = pin.AddrOfPinnedObject() };
            var success = protect
                ? CryptProtectData(ref data, "Thunderbridge", 0, 0, 0, uiForbidden, out output)
                : CryptUnprotectData(ref data, 0, 0, 0, 0, uiForbidden, out output);
            if (!success) throw new Win32Exception(Marshal.GetLastWin32Error());
            var result = new byte[output.Size];
            Marshal.Copy(output.Data, result, 0, result.Length);
            return result;
        }
        finally
        {
            if (output.Data != 0)
            {
                if (!protect)
                    for (int i = 0; i < output.Size; i++) Marshal.WriteByte(output.Data, i, 0);
                LocalFree(output.Data);
            }
            pin.Free();
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob { internal int Size; internal nint Data; }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(ref DataBlob input, string description, nint entropy,
        nint reserved, nint prompt, uint flags, out DataBlob output);

    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(ref DataBlob input, nint description, nint entropy,
        nint reserved, nint prompt, uint flags, out DataBlob output);

    [DllImport("kernel32.dll")]
    private static extern nint LocalFree(nint data);
}
