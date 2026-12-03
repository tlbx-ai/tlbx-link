using System.Security.Cryptography;
using Microsoft.AspNetCore.WebUtilities;

namespace Connect.Server.Data;

/// <summary>Input validation and hashing for tlbx Link protocol v2 (docs/PROTOCOL.md).</summary>
public static class LinkProtocol
{
    public const int MaximumRecordLength = 2048;
    public const int MaximumDevicesPerVault = 64;

    public static bool IsDeviceId(string? id) => id is { Length: 32 } && id.All(IsLowerHex);
    public static bool IsHostToken(string? token) => token is { Length: 64 } && token.All(IsLowerHex);

    /// <summary>Returns the lowercase hex SHA-256 of a canonical base64url 32-byte vault token, or null.</summary>
    public static string? VaultHash(string? token)
    {
        var bytes = Decode(token, 32);
        if (bytes is not { Length: 32 }) return null;
        try { return Convert.ToHexStringLower(SHA256.HashData(bytes)); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    /// <summary>Records are iv (12) ‖ ciphertext ‖ tag (16) and are never decrypted by the server.</summary>
    public static bool IsRecord(string? record) =>
        record is { Length: > 0 and <= MaximumRecordLength } && Decode(record, MaximumRecordLength) is { Length: >= 12 + 16 + 2 };

    private static byte[]? Decode(string? value, int maximum)
    {
        if (string.IsNullOrEmpty(value) || value.Length > (maximum * 4 + 2) / 3
            || value.Any(x => !char.IsAsciiLetterOrDigit(x) && x is not '-' and not '_')) return null;
        try
        {
            var bytes = WebEncoders.Base64UrlDecode(value);
            return bytes.Length <= maximum && WebEncoders.Base64UrlEncode(bytes) == value ? bytes : null;
        }
        catch (FormatException) { return null; }
    }

    private static bool IsLowerHex(char x) => x is >= '0' and <= '9' or >= 'a' and <= 'f';
}
