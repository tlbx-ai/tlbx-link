using System.Collections.Concurrent;
using System.Security.Cryptography;
using Connect.Server.Data;

namespace Connect.Server.Scopes;

/// <summary>
/// Bounded in-memory zero-knowledge pairing rendezvous broker.
/// Holds only ephemeral P-256 public keys and opaque AES-256-GCM ciphertext for at most 3 minutes.
/// </summary>
public sealed class PairingBroker
{
    private const int MaximumSessions = 512;
    private const int MaximumCiphertextBytes = 16384;
    private const int MaximumDeviceHintLength = 96;
    public static readonly TimeSpan SessionLifetime = TimeSpan.FromMinutes(3);
    private const string CodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    private readonly ConcurrentDictionary<string, PairingSlot> _slots = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, CourierSlot> _couriers = new(StringComparer.Ordinal);
    private readonly object _gate = new();

    public static string? NormalizeCode(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        Span<char> chars = stackalloc char[8];
        var count = 0;
        foreach (var ch in raw)
        {
            if (ch is '-' or ' ' or '\t' or '\r' or '\n') continue;
            var upper = char.ToUpperInvariant(ch);
            if (!CodeAlphabet.Contains(upper)) return null;
            if (count == 8) return null;
            chars[count++] = upper;
        }
        if (count != 8) return null;
        return string.Create(9, chars.ToArray(), static (dst, src) =>
        {
            src.AsSpan(0, 4).CopyTo(dst);
            dst[4] = '-';
            src.AsSpan(4, 4).CopyTo(dst[5..]);
        });
    }

    public static bool IsValidMode(string? mode) => mode is "device" or "temporary" or "computer";

    public PairingCreateResult CreateSession(string waiterPub, string mode, string? deviceHint, DateTimeOffset now)
    {
        if (LinkV3Protocol.DecodeP256PublicKey(waiterPub) is null || !IsValidMode(mode))
            return PairingCreateResult.Fail("invalid_pairing_request");

        var cleanHint = SanitizeHint(deviceHint);
        var expiresAt = now.Add(SessionLifetime);

        lock (_gate)
        {
            PruneExpiredLocked(now);
            if (_slots.Count >= MaximumSessions)
                return PairingCreateResult.Fail("pairing_capacity_reached");

            string code;
            do
            {
                code = GenerateCode();
            } while (_slots.ContainsKey(code));

            var pollSecret = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
            _slots[code] = new PairingSlot(code, waiterPub, mode, cleanHint, pollSecret, expiresAt);
            return PairingCreateResult.Ok(code, pollSecret, expiresAt.ToUnixTimeSeconds());
        }
    }

    public PairingLookupResult? GetForApprover(string? rawCode, DateTimeOffset now)
    {
        var code = NormalizeCode(rawCode);
        if (code is null) return null;
        if (!_slots.TryGetValue(code, out var slot)) return null;

        lock (slot)
        {
            if (slot.ExpiresAt <= now)
            {
                _slots.TryRemove(code, out _);
                return null;
            }
            return new PairingLookupResult(slot.Code, slot.WaiterPub, slot.Mode, slot.DeviceHint, slot.ExpiresAt.ToUnixTimeSeconds(), slot.Status);
        }
    }

    public PairingActionResult Approve(string? rawCode, string approverPub, string ciphertext, DateTimeOffset now)
    {
        var code = NormalizeCode(rawCode);
        if (code is null || LinkV3Protocol.DecodeP256PublicKey(approverPub) is null
            || !LinkV3Protocol.IsOpaqueCiphertext(ciphertext, MaximumCiphertextBytes))
            return new PairingActionResult(false, 400, "invalid_pairing_approval");

        if (!_slots.TryGetValue(code, out var slot))
            return new PairingActionResult(false, 404, "pairing_not_found");

        lock (slot)
        {
            if (slot.ExpiresAt <= now)
            {
                _slots.TryRemove(code, out _);
                return new PairingActionResult(false, 410, "pairing_expired");
            }
            if (slot.Status != "pending")
                return new PairingActionResult(false, 409, "pairing_already_completed");

            slot.ApproverPub = approverPub;
            slot.Ciphertext = ciphertext;
            slot.Status = "approved";
            return new PairingActionResult(true, 200, null);
        }
    }

    public PairingActionResult Reject(string? rawCode, DateTimeOffset now)
    {
        var code = NormalizeCode(rawCode);
        if (code is null)
            return new PairingActionResult(false, 400, "invalid_pairing_code");

        if (!_slots.TryGetValue(code, out var slot))
            return new PairingActionResult(false, 404, "pairing_not_found");

        lock (slot)
        {
            if (slot.ExpiresAt <= now)
            {
                _slots.TryRemove(code, out _);
                return new PairingActionResult(false, 410, "pairing_expired");
            }
            if (slot.Status != "pending")
                return new PairingActionResult(false, 409, "pairing_already_completed");

            slot.Status = "rejected";
            return new PairingActionResult(true, 200, null);
        }
    }

    public PairingPollResult Poll(string? rawCode, string? pollSecret, DateTimeOffset now)
    {
        var code = NormalizeCode(rawCode);
        if (code is null || !LinkV3Protocol.IsHex64(pollSecret))
            return new PairingPollResult(400, "invalid_poll", null, null, 0);

        if (!_slots.TryGetValue(code, out var slot))
            return new PairingPollResult(404, "expired", null, null, 0);

        lock (slot)
        {
            if (!CryptographicOperations.FixedTimeEquals(
                    System.Text.Encoding.UTF8.GetBytes(slot.PollSecret),
                    System.Text.Encoding.UTF8.GetBytes(pollSecret!)))
                return new PairingPollResult(401, "unauthorized", null, null, 0);

            if (slot.ExpiresAt <= now)
            {
                _slots.TryRemove(code, out _);
                return new PairingPollResult(410, "expired", null, null, 0);
            }

            if (slot.Status == "approved")
            {
                var pub = slot.ApproverPub;
                var ct = slot.Ciphertext;
                _slots.TryRemove(code, out _);
                return new PairingPollResult(200, "approved", pub, ct, slot.ExpiresAt.ToUnixTimeSeconds());
            }

            if (slot.Status == "rejected")
            {
                _slots.TryRemove(code, out _);
                return new PairingPollResult(200, "rejected", null, null, 0);
            }

            return new PairingPollResult(200, "pending", null, null, slot.ExpiresAt.ToUnixTimeSeconds());
        }
    }

    private void PruneExpiredLocked(DateTimeOffset now)
    {
        foreach (var pair in _slots)
        {
            if (pair.Value.ExpiresAt <= now)
                _slots.TryRemove(pair.Key, out _);
        }
        foreach (var pair in _couriers)
        {
            if (pair.Value.ExpiresAt <= now)
                _couriers.TryRemove(pair.Key, out _);
        }
    }

    /// <summary>
    /// Zero-knowledge single-use Key Courier dropbox (Schlüssel-Wasserträger).
    /// Holds only AES-256-GCM ciphertext whose key lives exclusively in the QR URL #fragment.
    /// </summary>
    public CourierCreateResult CreateCourier(string ciphertext, DateTimeOffset now)
    {
        if (!LinkV3Protocol.IsOpaqueCiphertext(ciphertext, MaximumCiphertextBytes))
            return CourierCreateResult.Fail("invalid_courier_payload");

        var expiresAt = now.Add(SessionLifetime);
        lock (_gate)
        {
            PruneExpiredLocked(now);
            if (_couriers.Count >= MaximumSessions)
                return CourierCreateResult.Fail("pairing_capacity_reached");

            string code;
            do
            {
                code = GenerateCode();
            } while (_couriers.ContainsKey(code));

            _couriers[code] = new CourierSlot(code, ciphertext, expiresAt);
            return CourierCreateResult.Ok(code, expiresAt.ToUnixTimeSeconds());
        }
    }

    public CourierPickupResult PickupCourier(string? rawCode, DateTimeOffset now)
    {
        var code = NormalizeCode(rawCode);
        if (code is null)
            return new CourierPickupResult(400, "invalid_courier_code", null);

        if (!_couriers.TryRemove(code, out var slot))
            return new CourierPickupResult(404, "courier_not_found", null);

        if (slot.ExpiresAt <= now)
            return new CourierPickupResult(410, "courier_expired", null);

        return new CourierPickupResult(200, null, slot.Ciphertext);
    }

    private static string GenerateCode()
    {
        Span<byte> raw = stackalloc byte[8];
        RandomNumberGenerator.Fill(raw);
        Span<char> chars = stackalloc char[9];
        for (var i = 0; i < 4; i++) chars[i] = CodeAlphabet[raw[i] % CodeAlphabet.Length];
        chars[4] = '-';
        for (var i = 0; i < 4; i++) chars[5 + i] = CodeAlphabet[raw[4 + i] % CodeAlphabet.Length];
        return new string(chars);
    }

    private static string SanitizeHint(string? hint)
    {
        if (string.IsNullOrWhiteSpace(hint)) return "Device";
        var cleaned = new string(hint.Trim().Where(ch => !char.IsControl(ch)).Take(MaximumDeviceHintLength).ToArray());
        return string.IsNullOrWhiteSpace(cleaned) ? "Device" : cleaned;
    }

    private sealed class PairingSlot(string code, string waiterPub, string mode, string deviceHint, string pollSecret, DateTimeOffset expiresAt)
    {
        public string Code { get; } = code;
        public string WaiterPub { get; } = waiterPub;
        public string Mode { get; } = mode;
        public string DeviceHint { get; } = deviceHint;
        public string PollSecret { get; } = pollSecret;
        public DateTimeOffset ExpiresAt { get; } = expiresAt;
        public string Status { get; set; } = "pending";
        public string? ApproverPub { get; set; }
        public string? Ciphertext { get; set; }
    }

    private sealed class CourierSlot(string code, string ciphertext, DateTimeOffset expiresAt)
    {
        public string Code { get; } = code;
        public string Ciphertext { get; } = ciphertext;
        public DateTimeOffset ExpiresAt { get; } = expiresAt;
    }
}

public sealed record PairingCreateResult(bool Success, string? Error, string? Code, string? PollSecret, long ExpiresAt)
{
    public static PairingCreateResult Ok(string code, string pollSecret, long expiresAt) => new(true, null, code, pollSecret, expiresAt);
    public static PairingCreateResult Fail(string error) => new(false, error, null, null, 0);
}

public sealed record PairingLookupResult(string Code, string WaiterPub, string Mode, string DeviceHint, long ExpiresAt, string Status);
public sealed record PairingActionResult(bool Success, int StatusCode, string? Error);
public sealed record PairingPollResult(int StatusCode, string Status, string? ApproverPub, string? Ciphertext, long ExpiresAt);
public sealed record CourierCreateResult(bool Success, string? Error, string? Code, long ExpiresAt)
{
    public static CourierCreateResult Ok(string code, long expiresAt) => new(true, null, code, expiresAt);
    public static CourierCreateResult Fail(string error) => new(false, error, null, 0);
}
public sealed record CourierPickupResult(int StatusCode, string? Error, string? Ciphertext);
