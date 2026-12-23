using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Microsoft.Extensions.Options;

namespace Connect.Server.Scopes;

/// <summary>
/// Best-effort, non-blocking GeoIP + User-Agent summary helper for browser session visibility.
/// Caches lookups in memory for 24h (bounded to 1024 entries) and never blocks WebSocket auth.
/// </summary>
public sealed class GeoIpResolver(IHttpClientFactory httpFactory, IOptions<ConnectOptions> options, ILogger<GeoIpResolver> logger)
{
    private const int MaximumCacheEntries = 1024;
    private static readonly TimeSpan CacheTtl = TimeSpan.FromHours(24);
    private readonly ConcurrentDictionary<string, CacheEntry> _cache = new(StringComparer.Ordinal);

    public static string? NormalizeIp(IPAddress? address)
    {
        if (address is null) return null;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        return address.ToString();
    }

    public static bool IsPrivateOrLoopback(IPAddress? address)
    {
        if (address is null) return true;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (IPAddress.IsLoopback(address)) return true;
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = address.GetAddressBytes();
            return b[0] == 10
                || (b[0] == 172 && b[1] is >= 16 and <= 31)
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 169 && b[1] == 254)
                || (b[0] == 100 && b[1] is >= 64 and <= 127);
        }
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.IsIPv6LinkLocal || address.IsIPv6SiteLocal) return true;
            var b = address.GetAddressBytes();
            return (b[0] & 0xfe) == 0xfc;
        }
        return false;
    }

    public static string? SummarizeUserAgent(string? ua)
    {
        if (string.IsNullOrWhiteSpace(ua)) return null;
        var s = ua.Trim();

        string browser;
        if (s.Contains("Edg/", StringComparison.OrdinalIgnoreCase)) browser = "Edge";
        else if (s.Contains("OPR/", StringComparison.OrdinalIgnoreCase) || s.Contains("Opera", StringComparison.OrdinalIgnoreCase)) browser = "Opera";
        else if (s.Contains("Firefox/", StringComparison.OrdinalIgnoreCase)) browser = "Firefox";
        else if (s.Contains("Chrome/", StringComparison.OrdinalIgnoreCase) && !s.Contains("Chromium/", StringComparison.OrdinalIgnoreCase)) browser = "Chrome";
        else if (s.Contains("CriOS/", StringComparison.OrdinalIgnoreCase)) browser = "Chrome";
        else if (s.Contains("FxiOS/", StringComparison.OrdinalIgnoreCase)) browser = "Firefox";
        else if (s.Contains("Safari/", StringComparison.OrdinalIgnoreCase)) browser = "Safari";
        else if (s.Contains("tlbx", StringComparison.OrdinalIgnoreCase)) browser = "tlbx App";
        else browser = "Browser";

        string os;
        if (s.Contains("iPhone", StringComparison.OrdinalIgnoreCase)) os = "iPhone";
        else if (s.Contains("iPad", StringComparison.OrdinalIgnoreCase)) os = "iPad";
        else if (s.Contains("Android", StringComparison.OrdinalIgnoreCase)) os = "Android";
        else if (s.Contains("Windows NT", StringComparison.OrdinalIgnoreCase)) os = "Windows";
        else if (s.Contains("Macintosh", StringComparison.OrdinalIgnoreCase) || s.Contains("Mac OS X", StringComparison.OrdinalIgnoreCase)) os = "macOS";
        else if (s.Contains("CrOS", StringComparison.OrdinalIgnoreCase)) os = "ChromeOS";
        else if (s.Contains("Linux", StringComparison.OrdinalIgnoreCase)) os = "Linux";
        else os = "Unknown OS";

        return $"{browser} · {os}";
    }

    public async Task<string?> ResolveLocationAsync(IPAddress? address, CancellationToken ct)
    {
        if (!options.Value.EnableGeoIp) return null;
        if (address is null) return null;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (IsPrivateOrLoopback(address)) return "Local network";

        var ip = address.ToString();
        var now = DateTimeOffset.UtcNow;
        if (_cache.TryGetValue(ip, out var cached) && cached.ExpiresAt > now)
            return cached.Location;

        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(3));
            var client = httpFactory.CreateClient("geoip");
            using var resp = await client.GetAsync($"https://ipwho.is/{Uri.EscapeDataString(ip)}?fields=success,city,region,country_code", timeoutCts.Token);
            if (!resp.IsSuccessStatusCode) return null;

            await using var stream = await resp.Content.ReadAsStreamAsync(timeoutCts.Token);
            using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: timeoutCts.Token);
            var root = doc.RootElement;
            if (!root.TryGetProperty("success", out var okProp) || okProp.ValueKind != JsonValueKind.True)
                return null;

            var city = root.TryGetProperty("city", out var c) && c.ValueKind == JsonValueKind.String ? c.GetString()?.Trim() : null;
            var cc = root.TryGetProperty("country_code", out var co) && co.ValueKind == JsonValueKind.String ? co.GetString()?.Trim() : null;
            var region = root.TryGetProperty("region", out var r) && r.ValueKind == JsonValueKind.String ? r.GetString()?.Trim() : null;

            var parts = new List<string>(2);
            if (!string.IsNullOrWhiteSpace(city)) parts.Add(city);
            else if (!string.IsNullOrWhiteSpace(region)) parts.Add(region);
            if (!string.IsNullOrWhiteSpace(cc)) parts.Add(cc);
            var location = parts.Count > 0 ? string.Join(", ", parts) : null;

            if (_cache.Count >= MaximumCacheEntries) _cache.Clear();
            _cache[ip] = new CacheEntry(location, now.Add(CacheTtl));
            return location;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogDebug("GeoIP lookup skipped ({Reason}).", ex.GetType().Name);
            return null;
        }
    }

    private sealed record CacheEntry(string? Location, DateTimeOffset ExpiresAt);
}
