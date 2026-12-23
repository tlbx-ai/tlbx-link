using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;

namespace Connect.Server.Data;

/// <summary>Cryptographic verification and validation for tlbx Link protocol v3 (docs/PROTOCOL.md).</summary>
public static class LinkV3Protocol
{
    public const int MaximumRecordLength = 2048;
    public const int MaximumPresenceLength = 8192;
    public const int MaximumPayloadLength = 8192;
    public const int MaximumNodesPerScope = 128;
    public const int MaximumInvitesPerScope = 64;
    public const int MaximumRevokedNodeIds = 1024;
    public const long MaximumInviteLifetimeSeconds = 7 * 24 * 3600;

    public static bool IsHex32(string? value) => value is { Length: 32 } && value.All(IsLowerHex);
    public static bool IsHex64(string? value) => value is { Length: 64 } && value.All(IsLowerHex);
    public static bool IsNodeKind(string? kind) => kind is "box" or "browser";
    public static bool IsInviteKind(string? kind) => kind is "box" or "browser" or "any";

    public static bool IsOpaqueCiphertext(string? value, int maximumBytes) =>
        value is { Length: > 0 } && DecodeB64Url(value, maximumBytes) is { Length: >= 12 + 16 + 2 };

    public static string ComputeScopeId(string origin, byte[] scopePubUncompressed)
    {
        var prefix = Encoding.UTF8.GetBytes($"tlbx-link/v3/scope|{origin}|");
        var input = new byte[prefix.Length + scopePubUncompressed.Length];
        prefix.CopyTo(input, 0);
        scopePubUncompressed.CopyTo(input, prefix.Length);
        return Convert.ToHexStringLower(SHA256.HashData(input))[..32];
    }

    public static string ComputeNodeId(string origin, string scopeId, byte[] nodePubUncompressed)
    {
        var prefix = Encoding.UTF8.GetBytes($"tlbx-link/v3/node|{origin}|{scopeId}|");
        var input = new byte[prefix.Length + nodePubUncompressed.Length];
        prefix.CopyTo(input, 0);
        nodePubUncompressed.CopyTo(input, prefix.Length);
        return Convert.ToHexStringLower(SHA256.HashData(input))[..32];
    }

    public static byte[]? DecodeP256PublicKey(string? b64u)
    {
        var bytes = DecodeB64Url(b64u, 65);
        return bytes is { Length: 65 } && bytes[0] == 0x04 ? bytes : null;
    }

    public static byte[]? DecodeP256Signature(string? b64u)
    {
        var bytes = DecodeB64Url(b64u, 64);
        return bytes is { Length: 64 } ? bytes : null;
    }

    public static byte[]? DecodeB64Url(string? value, int maximumBytes)
    {
        if (string.IsNullOrEmpty(value) || value.Length > (maximumBytes * 4 + 2) / 3 + 2
            || value.Any(x => !char.IsAsciiLetterOrDigit(x) && x is not '-' and not '_'))
            return null;
        try
        {
            var bytes = WebEncoders.Base64UrlDecode(value);
            return bytes.Length <= maximumBytes && WebEncoders.Base64UrlEncode(bytes) == value ? bytes : null;
        }
        catch (FormatException)
        {
            return null;
        }
    }

    public static bool VerifyDomainSignature(byte[] publicKeyUncompressed, string domainPrefix, ReadOnlySpan<byte> payload, byte[] signatureIeeeP1363)
    {
        if (publicKeyUncompressed.Length != 65 || publicKeyUncompressed[0] != 0x04 || signatureIeeeP1363.Length != 64)
            return false;

        try
        {
            var parameters = new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint
                {
                    X = publicKeyUncompressed[1..33],
                    Y = publicKeyUncompressed[33..65]
                }
            };
            using var ecdsa = ECDsa.Create(parameters);
            var prefixBytes = Encoding.UTF8.GetBytes(domainPrefix);
            var message = new byte[prefixBytes.Length + payload.Length];
            prefixBytes.CopyTo(message, 0);
            payload.CopyTo(message.AsSpan(prefixBytes.Length));
            return ecdsa.VerifyData(message, signatureIeeeP1363, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    public static bool TryParseJsonObject(byte[] utf8, out JsonDocument? document)
    {
        document = null;
        try
        {
            var parsed = JsonDocument.Parse(utf8);
            if (parsed.RootElement.ValueKind != JsonValueKind.Object)
            {
                parsed.Dispose();
                return false;
            }
            document = parsed;
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    public static bool TryGetString(JsonElement root, string name, out string value)
    {
        value = "";
        if (!root.TryGetProperty(name, out var prop) || prop.ValueKind != JsonValueKind.String) return false;
        value = prop.GetString() ?? "";
        return true;
    }

    public static bool TryGetInt64(JsonElement root, string name, out long value)
    {
        value = 0;
        return root.TryGetProperty(name, out var prop) && prop.ValueKind == JsonValueKind.Number && prop.TryGetInt64(out value);
    }

    private static bool IsLowerHex(char x) => x is >= '0' and <= '9' or >= 'a' and <= 'f';
}
