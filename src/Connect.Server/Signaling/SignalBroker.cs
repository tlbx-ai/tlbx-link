using System.Collections.Concurrent;
using System.Net.WebSockets;
using System.Security.Claims;
using System.Buffers;
using System.Text.Json;
using Connect.Server.Data;
using Connect.Server.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity;

namespace Connect.Server.Signaling;

public sealed class SignalBroker(IServiceScopeFactory scopes, IceServerFactory iceFactory, ILogger<SignalBroker> logger, AuthGates gates) : BackgroundService
{
    // The native host accepts up to eight simultaneous peer transports.
    private const int MaximumConnectionsPerDevice = 8;

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private readonly ConcurrentDictionary<string, DeviceSocket> _devices = new();
    private readonly ConcurrentDictionary<string, BrowserConnection> _connections = new();
    private readonly Dictionary<(string Owner, string Session), DateTimeOffset> _revokedSessions = new();
    private readonly SemaphoreSlim _deviceRegistration = new(1, 1);
    private readonly object _connectionGate = new();
    private DateTimeOffset _nextSessionCleanup;
    public bool IsOnline(string deviceId) => _devices.TryGetValue(deviceId, out var peer) && !peer.Peer.Token.IsCancellationRequested;

    public async Task<(ConnectionResult? Connection, string? Error)> CreateConnectionAsync(string ownerId, string loginSession,
        string familyId, DateTimeOffset ticketExpiresAt, string deviceId, bool relayOnly, Guid? browserInstance, bool directOnly = false)
    {
        if (relayOnly && directOnly) return (null, "invalid_transport_mode");
        BrowserConnection? previous = null;
        ConnectionResult result;
        lock (_connectionGate)
        {
            var now = DateTimeOffset.UtcNow;
            if (ticketExpiresAt <= now || _revokedSessions.ContainsKey((ownerId, loginSession))) return (null, "fresh_login_required");
            if (!_devices.TryGetValue(deviceId, out var device) || device.OwnerId != ownerId || device.Peer.Token.IsCancellationRequested)
                return (null, "device_offline");
            if (browserInstance is not null)
            {
                previous = _connections.Values.FirstOrDefault(x => ReferenceEquals(x.Device, device) && x.OwnerId == ownerId
                    && x.LoginSession == loginSession && x.BrowserInstance == browserInstance && x.ExpiresAt > now);
                if (previous is { Attached: false } && previous.RelayOnly == relayOnly && previous.DirectOnly == directOnly)
                    return (new ConnectionResult(previous.Id, previous.IceServers), null);
            }

            var live = _connections.Values.Where(x => !ReferenceEquals(x, previous) && x.ExpiresAt > now && IsCurrent(x.Device)).ToArray();
            if (ConnectionLimit(live, ownerId, deviceId) is { } limit) return (null, limit);
            var pending = live.Where(x => !x.Attached).ToArray();
            if (_connections.Count >= 256 || pending.Length >= 128 || pending.Count(x => x.OwnerId == ownerId) >= 16
                || pending.Count(x => x.Device.Id == deviceId) >= 8) return (null, "connection_pending_limit");

            var id = Guid.NewGuid().ToString("N");
            var ice = iceFactory.Create(id, directOnly);
            if (relayOnly && !ice.Any(x => x.Username is not null)) return (null, "relay_unavailable");
            // Keep the capacity check and replacement atomic, including overlapping POSTs from one tab.
            if (previous is not null) _connections.TryRemove(previous.Id, out _);
            _connections[id] = new BrowserConnection(id, ownerId, loginSession, familyId, ticketExpiresAt, device, ice, relayOnly, directOnly, browserInstance);
            result = new ConnectionResult(id, ice);
        }
        if (previous is not null) await RetireConnectionAsync(previous, notifyDevice: true);
        return (result, null);
    }

    private static string? ConnectionLimit(IEnumerable<BrowserConnection> live, string ownerId, string deviceId)
    {
        var attached = live.Where(x => x.Attached && x.Browser?.Token.IsCancellationRequested != true).ToArray();
        if (attached.Count(x => x.Device.Id == deviceId) >= MaximumConnectionsPerDevice) return "connection_device_limit";
        if (attached.Count(x => x.OwnerId == ownerId) >= 8) return "connection_owner_limit";
        return attached.Length >= 128 ? "connection_service_limit" : null;
    }

    public async Task RunDeviceAsync(HttpContext http)
    {
        if (!http.WebSockets.IsWebSocketRequest) { http.Response.StatusCode = 400; return; }
        var authorization = http.Request.Headers.Authorization.ToString();
        if (!authorization.StartsWith("Bearer ", StringComparison.Ordinal) || authorization.Length != 71)
        { http.Response.StatusCode = 401; return; }
        var hash = SecurityPolicy.Hash(authorization[7..]);
        string deviceId;
        using (var lookupScope = scopes.CreateScope())
        {
            var lookupDb = lookupScope.ServiceProvider.GetRequiredService<ConnectDbContext>();
            var candidate = await lookupDb.Devices.AsNoTracking().SingleOrDefaultAsync(x => x.TokenHash == hash, http.RequestAborted);
            if (candidate is null) { http.Response.StatusCode = 401; return; }
            deviceId = candidate.Id;
        }
        DeviceSocket? previous = null;
        DeviceSocket current;
        await _deviceRegistration.WaitAsync(http.RequestAborted);
        try
        {
            string ownerId;
            using (var scope = scopes.CreateScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<ConnectDbContext>();
                var device = await db.Devices.AsNoTracking().SingleOrDefaultAsync(x => x.Id == deviceId && x.TokenHash == hash, http.RequestAborted);
                if (device is null) { http.Response.StatusCode = 401; return; }
                ownerId = device.OwnerId;
            }
            var socket = await http.WebSockets.AcceptWebSocketAsync();
            current = new(deviceId, ownerId, new SocketPeer(socket));
            lock (_connectionGate)
            {
                _devices.TryGetValue(deviceId, out previous);
                _devices[deviceId] = current;
            }
        }
        finally { _deviceRegistration.Release(); }
        if (previous is not null)
        {
            await CloseDeviceConnectionsAsync(previous);
            await previous.Peer.DisposeAsync();
        }
        var write = current.Peer.WriteLoopAsync();
        try
        {
            await ReceiveLoopAsync(current.Peer, async raw =>
            {
                using var parsed = JsonDocument.Parse(raw);
                var root = parsed.RootElement;
                if (!TryString(root, "connectionId", 32, out var id) || !_connections.TryGetValue(id!, out var connection)
                    || !ReferenceEquals(connection.Device, current)) return;
                var normalized = NormalizeMessage(root, fromDevice: true, connectionId: null);
                if (normalized is null) throw new InvalidDataException("Invalid signaling message.");
                var terminal = root.GetProperty("type").GetString() == "close" || IsTerminalState(root);
                var browser = connection.Browser;
                if (terminal)
                {
                    // The host has already retired this peer. Free its slot even if the browser still has signaling open.
                    lock (_connectionGate)
                    {
                        if (!_connections.TryRemove(connection.Id, out _)) return;
                    }
                    if (browser is not null) await browser.FinishAsync(normalized);
                }
                else if (browser is not null)
                {
                    try { await browser.SendAsync(normalized); }
                    catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or System.Threading.Channels.ChannelClosedException)
                    {
                        // One failed browser must not disconnect the device or its other tabs.
                        await CloseConnectionAsync(connection.Id);
                    }
                }
            }, http.RequestAborted);
        }
        catch (Exception ex) when (ex is WebSocketException or OperationCanceledException or JsonException or InvalidDataException or ObjectDisposedException or System.Threading.Channels.ChannelClosedException)
        { logger.LogDebug("Device signaling ended ({Reason}).", ex.GetType().Name); }
        finally
        {
            lock (_connectionGate)
                _devices.TryRemove(new KeyValuePair<string, DeviceSocket>(current.Id, current));
            await CloseDeviceConnectionsAsync(current);
            await current.Peer.DisposeAsync();
            await write;
        }
    }

    public async Task RunBrowserAsync(HttpContext http, string id)
    {
        var owner = http.User.FindFirstValue(ClaimTypes.NameIdentifier);
        var session = await AccountEndpoints.GetLoginSessionAsync(http);
        if (session is null)
        {
            http.Response.StatusCode = 401;
            await http.Response.WriteAsJsonAsync(new { error = "fresh_login_required" }, http.RequestAborted);
            return;
        }
        if (!http.WebSockets.IsWebSocketRequest) { http.Response.StatusCode = 400; return; }
        if (!_connections.TryGetValue(id, out var connection) || connection.OwnerId != owner || connection.LoginSession != session.Value.Id
            || connection.ExpiresAt <= DateTimeOffset.UtcNow)
        { http.Response.StatusCode = 404; return; }
        var device = connection.Device;
        if (!IsCurrent(device)) { http.Response.StatusCode = 409; return; }
        lock (_connectionGate)
        {
            var now = DateTimeOffset.UtcNow;
            if (!_connections.TryGetValue(id, out var liveConnection) || !ReferenceEquals(liveConnection, connection)
                || connection.ExpiresAt <= now || !IsCurrent(device)) { http.Response.StatusCode = 404; return; }
            var live = _connections.Values.Where(x => x.ExpiresAt > now && IsCurrent(x.Device));
            if (connection.Attached || ConnectionLimit(live, owner!, device.Id) is not null)
            { http.Response.StatusCode = 409; return; }
            connection.Attached = true;
        }
        SocketPeer? browser = null;
        var write = Task.CompletedTask;
        try
        {
            browser = new SocketPeer(await http.WebSockets.AcceptWebSocketAsync());
            Task connect;
            lock (_connectionGate)
            {
                // Revocation or a host reconnect may race the WebSocket handshake.
                if (!_connections.TryGetValue(id, out var live) || !ReferenceEquals(live, connection) || !IsCurrent(device)) return;
                if (_revokedSessions.ContainsKey((connection.OwnerId, connection.LoginSession)) || connection.TicketExpiresAt <= DateTimeOffset.UtcNow) return;
                connection.Browser = browser;
                connection.ExpiresAt = connection.TicketExpiresAt;
                // Queue the connect before a concurrent logout can queue its close.
                connect = device.Peer.SendAsync(JsonSerializer.SerializeToUtf8Bytes(new
                {
                    type = "connect", connectionId = id, iceServers = connection.IceServers, relayOnly = connection.RelayOnly
                }, JsonOptions));
            }
            write = browser.WriteLoopAsync();
            await connect;
            using var sessionLifetime = CancellationTokenSource.CreateLinkedTokenSource(http.RequestAborted);
            var remaining = connection.ExpiresAt - DateTimeOffset.UtcNow;
            if (remaining <= TimeSpan.Zero) return;
            sessionLifetime.CancelAfter(remaining);
            await ReceiveLoopAsync(browser, async raw =>
            {
                using var parsed = JsonDocument.Parse(raw);
                var normalized = NormalizeMessage(parsed.RootElement, fromDevice: false, connectionId: id);
                if (normalized is null) throw new InvalidDataException("Invalid signaling message.");
                await device.Peer.SendAsync(normalized);
                if (parsed.RootElement.GetProperty("type").GetString() == "close") await CloseConnectionAsync(id, notifyDevice: false);
            }, sessionLifetime.Token);
        }
        catch (Exception ex) when (ex is WebSocketException or OperationCanceledException or JsonException or InvalidDataException or ObjectDisposedException or System.Threading.Channels.ChannelClosedException)
        { logger.LogDebug("Browser signaling ended ({Reason}).", ex.GetType().Name); }
        finally
        {
            await CloseConnectionAsync(id);
            if (browser is not null) await browser.DisposeAsync();
            await write;
        }
    }

    public async Task DisconnectDeviceAsync(string id)
    {
        DeviceSocket? peer;
        await _deviceRegistration.WaitAsync();
        try { lock (_connectionGate) _devices.TryRemove(id, out peer); }
        finally { _deviceRegistration.Release(); }
        if (peer is not null)
        {
            await CloseDeviceConnectionsAsync(peer);
            await peer.Peer.DisposeAsync();
        }
    }

    public async Task DisconnectFamilyAsync(string familyId, string? deviceId, List<IdentityUserToken<string>> members)
    {
        string[] close;
        lock (_connectionGate)
        {
            foreach (var member in members.Where(x => deviceId is null || x.Value![13..] == deviceId))
            {
                var sid = member.Name[(familyId.Length + 1)..];
                var expiry = long.Parse(member.Value![..12], System.Globalization.CultureInfo.InvariantCulture);
                _revokedSessions[(member.UserId, sid)] = DateTimeOffset.FromUnixTimeSeconds(expiry);
            }
            close = _connections.Values.Where(x => x.FamilyId == familyId && (deviceId is null || x.Device.Id == deviceId)).Select(x => x.Id).ToArray();
        }
        foreach (var id in close) await CloseConnectionAsync(id);
    }

    private bool IsCurrent(DeviceSocket device) => !device.Peer.Token.IsCancellationRequested
        && _devices.TryGetValue(device.Id, out var current) && ReferenceEquals(device, current);

    private async Task CloseDeviceConnectionsAsync(DeviceSocket device)
    {
        foreach (var connection in _connections.Values.Where(x => ReferenceEquals(x.Device, device)))
            await CloseConnectionAsync(connection.Id, notifyDevice: false);
    }

    private async Task CloseConnectionAsync(string id, bool notifyDevice = true)
    {
        BrowserConnection? connection;
        lock (_connectionGate)
        {
            if (!_connections.TryRemove(id, out connection)) return;
        }
        await RetireConnectionAsync(connection, notifyDevice);
    }

    private static async Task RetireConnectionAsync(BrowserConnection connection, bool notifyDevice)
    {
        if (notifyDevice && connection.Browser is not null)
        {
            try { await connection.Device.Peer.SendAsync(JsonSerializer.SerializeToUtf8Bytes(new { type = "close", connectionId = connection.Id })); }
            catch (OperationCanceledException) { }
            catch (System.Threading.Channels.ChannelClosedException) { }
            catch (ObjectDisposedException) { }
        }
        if (connection.Browser is not null) await connection.Browser.DisposeAsync();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(15));
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                lock (_connectionGate)
                {
                    foreach (var entry in _revokedSessions.Where(x => x.Value <= DateTimeOffset.UtcNow).ToArray())
                        _revokedSessions.Remove(entry.Key);
                }
                foreach (var connection in _connections.Values.Where(x => x.ExpiresAt <= DateTimeOffset.UtcNow))
                    await CloseConnectionAsync(connection.Id);
                if (_nextSessionCleanup <= DateTimeOffset.UtcNow)
                {
                    _nextSessionCleanup = DateTimeOffset.UtcNow.AddMinutes(1);
                    try { await PruneExpiredMembershipAsync(stoppingToken); }
                    catch (DbUpdateException) { logger.LogWarning("Expired session metadata cleanup was deferred."); }
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
    }

    private async Task PruneExpiredMembershipAsync(CancellationToken ct)
    {
        await gates.SessionGate.WaitAsync(ct);
        try
        {
            using var scope = scopes.CreateScope();
            await KeySessions.PruneAsync(scope.ServiceProvider.GetRequiredService<ConnectDbContext>());
        }
        finally { gates.SessionGate.Release(); }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        foreach (var id in _connections.Keys) await CloseConnectionAsync(id);
        foreach (var peer in _devices.Values) await peer.Peer.DisposeAsync();
        _devices.Clear();
        await base.StopAsync(cancellationToken);
    }

    private static async Task ReceiveLoopAsync(SocketPeer peer, Func<ReadOnlyMemory<byte>, Task> process, CancellationToken requestAbort)
    {
        const int maximum = 160 * 1024;
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(peer.Token, requestAbort);
        var buffer = ArrayPool<byte>.Shared.Rent(16 * 1024);
        try
        {
            while (!lifetime.IsCancellationRequested && peer.Socket.State == WebSocketState.Open)
            {
                var length = 0;
                ValueWebSocketReceiveResult result;
                do
                {
                    if (length == maximum) throw new InvalidDataException("Signaling message is too large.");
                    if (length == buffer.Length)
                    {
                        var grown = ArrayPool<byte>.Shared.Rent(Math.Min(maximum, buffer.Length * 2));
                        buffer.AsSpan(0, length).CopyTo(grown);
                        ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
                        buffer = grown;
                    }
                    result = await peer.Socket.ReceiveAsync(buffer.AsMemory(length, Math.Min(16 * 1024, Math.Min(buffer.Length, maximum) - length)), lifetime.Token);
                    if (result.MessageType == WebSocketMessageType.Close) return;
                    if (result.MessageType != WebSocketMessageType.Text)
                        throw new InvalidDataException("Signaling message must be text.");
                    length += result.Count;
                } while (!result.EndOfMessage);
                // Parsing/forwarding finishes before this socket reuses the buffer.
                await process(buffer.AsMemory(0, length));
            }
        }
        finally { ArrayPool<byte>.Shared.Return(buffer, clearArray: true); }
    }

    private static bool IsTerminalState(JsonElement message) => message.GetProperty("type").GetString() == "state"
        && message.GetProperty("state").GetString() is "failed" or "closed" or "authentication-timeout";

    private static byte[]? NormalizeMessage(JsonElement root, bool fromDevice, string? connectionId)
    {
        if (root.ValueKind != JsonValueKind.Object || !TryString(root, "type", 16, out var type)) return null;
        var message = new Dictionary<string, object?> { ["type"] = type };
        if (connectionId is not null) message["connectionId"] = connectionId;
        switch (type)
        {
            case "offer" when !fromDevice:
            case "answer" when fromDevice:
                if (!TryString(root, "sdp", 128 * 1024, out var sdp) || string.IsNullOrWhiteSpace(sdp)) return null;
                message["sdp"] = sdp;
                break;
            case "candidate":
                if (!TryString(root, "candidate", 4096, out var candidate)) return null;
                message["candidate"] = candidate;
                if (root.TryGetProperty("sdpMid", out var mid) && mid.ValueKind != JsonValueKind.Null)
                {
                    if (mid.ValueKind != JsonValueKind.String || mid.GetString()!.Length > 64) return null;
                    message["sdpMid"] = mid.GetString();
                }
                if (root.TryGetProperty("sdpMLineIndex", out var index) && index.ValueKind != JsonValueKind.Null)
                {
                    if (index.ValueKind != JsonValueKind.Number || !index.TryGetInt32(out var number) || number < 0 || number > 64) return null;
                    message["sdpMLineIndex"] = number;
                }
                break;
            case "state":
                if (!TryString(root, "state", 32, out var state) || !state!.All(x => char.IsAsciiLetter(x) || x == '-')) return null;
                if (fromDevice && state is "failed" or "closed" or "authentication-timeout")
                {
                    // Older portal clients already handle errors, but ignore host state events.
                    message["type"] = "error";
                    message["message"] = state == "authentication-timeout"
                        ? "Der Zielrechner hat den Verbindungsaufbau wegen Zeitüberschreitung beendet. Der Datenkanal oder der Schlüsselnachweis konnte nicht abgeschlossen werden."
                        : "Der Zielrechner konnte den Datenkanal nicht aufbauen oder hat ihn geschlossen. Prüfe die Netzwerk- und TURN-Erreichbarkeit.";
                }
                else message["state"] = state;
                break;
            case "close": break;
            default: return null;
        }
        return JsonSerializer.SerializeToUtf8Bytes(message, JsonOptions);
    }

    private static bool TryString(JsonElement root, string key, int max, out string? value)
    {
        value = null;
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty(key, out var property) || property.ValueKind != JsonValueKind.String) return false;
        value = property.GetString();
        return value is not null && value.Length <= max;
    }

    private sealed record DeviceSocket(string Id, string OwnerId, SocketPeer Peer);
    private sealed class BrowserConnection(string id, string ownerId, string loginSession, string familyId, DateTimeOffset ticketExpiresAt, DeviceSocket device, IceServer[] iceServers, bool relayOnly, bool directOnly, Guid? browserInstance)
    {
        public string Id { get; } = id;
        public string OwnerId { get; } = ownerId;
        public string LoginSession { get; } = loginSession;
        public string FamilyId { get; } = familyId;
        public DateTimeOffset TicketExpiresAt { get; } = ticketExpiresAt < DateTimeOffset.UtcNow.AddHours(8) ? ticketExpiresAt : DateTimeOffset.UtcNow.AddHours(8);
        public DeviceSocket Device { get; } = device;
        public IceServer[] IceServers { get; } = iceServers;
        public bool RelayOnly { get; } = relayOnly;
        public bool DirectOnly { get; } = directOnly;
        public Guid? BrowserInstance { get; } = browserInstance;
        public bool Attached { get; set; }
        public SocketPeer? Browser { get; set; }
        public DateTimeOffset ExpiresAt { get; set; } = ticketExpiresAt < DateTimeOffset.UtcNow.AddSeconds(25) ? ticketExpiresAt : DateTimeOffset.UtcNow.AddSeconds(25);
    }

    public sealed record ConnectionResult(string ConnectionId, IceServer[] IceServers);
}
