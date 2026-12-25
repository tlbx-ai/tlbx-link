using System.Buffers;
using System.Collections.Concurrent;
using System.Net.WebSockets;
using System.Text.Json;
using Connect.Server.Data;
using Connect.Server.Security;
using Connect.Server.Signaling;
using Microsoft.EntityFrameworkCore;

namespace Connect.Server.Scopes;

/// <summary>
/// Unified Link v3 signaling, live encrypted presence, and revocation broadcast broker
/// for both boxes and browsers within isolated scopes.
/// </summary>
public sealed class ScopeSignalBroker(
    IServiceScopeFactory scopes,
    IceServerFactory iceFactory,
    GeoIpResolver geoIp,
    ILogger<ScopeSignalBroker> logger) : BackgroundService
{
    private const int MaximumConnectionsPerNode = 16;
    private const int MaximumTabsPerBrowserNode = 16;
    private const int MaximumTotalConnections = 512;
    private const int MaximumDetachedConnections = 4096;
    private static readonly TimeSpan AuthTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan ConnectionLifetime = TimeSpan.FromHours(12);
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private readonly Dictionary<NodeKey, List<NodeSocket>> _nodes = new();
    private readonly ConcurrentDictionary<string, PeerConnection> _connections = new();
    // Tunnels outlive signaling. Remember them only so that removing a node still closes them.
    private readonly Dictionary<string, PeerConnection> _detached = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _registrationGate = new(1, 1);
    private readonly object _gate = new();

    public bool IsOnline(string scopeId, string nodeId)
    {
        lock (_gate)
        {
            return _nodes.TryGetValue(new NodeKey(scopeId, nodeId), out var list)
                && list.Any(n => !n.Peer.Token.IsCancellationRequested);
        }
    }

    public string? GetPresence(string scopeId, string nodeId)
    {
        lock (_gate)
        {
            if (!_nodes.TryGetValue(new NodeKey(scopeId, nodeId), out var list)) return null;
            for (var i = list.Count - 1; i >= 0; i--)
            {
                var n = list[i];
                if (!n.Peer.Token.IsCancellationRequested && Volatile.Read(ref n.PresencePayload) is { } p)
                    return p;
            }
            return null;
        }
    }

    public async Task RunNodeAsync(HttpContext http)
    {
        if (!http.WebSockets.IsWebSocketRequest)
        {
            http.Response.StatusCode = 400;
            return;
        }

        using var socket = await http.WebSockets.AcceptWebSocketAsync();
        await using var peer = new SocketPeer(socket);

        AuthPayload? auth;
        try
        {
            using var authCts = CancellationTokenSource.CreateLinkedTokenSource(http.RequestAborted);
            authCts.CancelAfter(AuthTimeout);
            auth = await ReadAuthFrameAsync(peer, authCts.Token);
        }
        catch (Exception ex) when (ex is OperationCanceledException or WebSocketException or JsonException or InvalidDataException)
        {
            logger.LogDebug("Link v3 node auth failed ({Reason}).", ex.GetType().Name);
            return;
        }

        if (auth is null || !LinkV3Protocol.IsHex32(auth.ScopeId) || !LinkV3Protocol.IsHex32(auth.NodeId) || !LinkV3Protocol.IsHex64(auth.NodeToken))
            return;

        var tokenHash = SecurityPolicy.Hash(auth.NodeToken!);
        LinkScope? scopeEntity;
        ScopeNode? nodeEntity;
        List<ScopeNode> scopePeers;
        List<NodeSocket> replaced = [];
        NodeSocket current;

        await _registrationGate.WaitAsync(http.RequestAborted);
        try
        {
            using var dbScope = scopes.CreateScope();
            var db = dbScope.ServiceProvider.GetRequiredService<ConnectDbContext>();
            var nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            nodeEntity = await db.ScopeNodes.AsNoTracking()
                .SingleOrDefaultAsync(x => x.ScopeId == auth.ScopeId && x.Id == auth.NodeId && x.TokenHash == tokenHash, http.RequestAborted);
            if (nodeEntity is null || (nodeEntity.ExpiresAt is long exp && exp <= nowUnix))
            {
                if (nodeEntity is not null)
                {
                    await db.ScopeNodes.Where(x => x.ScopeId == auth.ScopeId && x.Id == auth.NodeId).ExecuteDeleteAsync(http.RequestAborted);
                }
                await SendRawAsync(peer, new { type = "error", error = "unauthorized" });
                return;
            }

            scopeEntity = await db.Scopes.AsNoTracking()
                .SingleOrDefaultAsync(x => x.Id == auth.ScopeId, http.RequestAborted);
            if (scopeEntity is null)
            {
                await SendRawAsync(peer, new { type = "error", error = "scope_not_found" });
                return;
            }

            var remoteIpObj = http.Connection.RemoteIpAddress;
            var lastIp = GeoIpResolver.NormalizeIp(remoteIpObj);
            var lastUa = GeoIpResolver.SummarizeUserAgent(http.Request.Headers.UserAgent.ToString());
            nodeEntity.LastSeenAt = nowUnix;
            if (lastUa is not null) nodeEntity.LastUserAgent = lastUa;
            if (lastIp is not null) nodeEntity.LastIp = lastIp;

            // Persist last-seen telemetry and optional GeoIP off the critical auth/connect path
            // so SQLite write locks never stall WebSocket ready or 1-RTT peer_connect.
            {
                var scopeIdCopy = auth.ScopeId!;
                var nodeIdCopy = auth.NodeId!;
                var kindCopy = nodeEntity.Kind;
                var uaCopy = lastUa ?? nodeEntity.LastUserAgent;
                var ipCopy = lastIp ?? nodeEntity.LastIp;
                _ = Task.Run(async () =>
                {
                    try
                    {
                        using var metaScope = scopes.CreateScope();
                        var metaDb = metaScope.ServiceProvider.GetRequiredService<ConnectDbContext>();
                        await metaDb.ScopeNodes
                            .Where(x => x.ScopeId == scopeIdCopy && x.Id == nodeIdCopy)
                            .ExecuteUpdateAsync(setters => setters
                                .SetProperty(x => x.LastSeenAt, nowUnix)
                                .SetProperty(x => x.LastUserAgent, uaCopy)
                                .SetProperty(x => x.LastIp, ipCopy));
                        if (remoteIpObj is not null && kindCopy == "browser")
                        {
                            var location = await geoIp.ResolveLocationAsync(remoteIpObj, CancellationToken.None);
                            if (string.IsNullOrWhiteSpace(location)) return;
                            await metaDb.ScopeNodes
                                .Where(x => x.ScopeId == scopeIdCopy && x.Id == nodeIdCopy)
                                .ExecuteUpdateAsync(s => s.SetProperty(x => x.LastLocation, location));
                            await BroadcastToScopeAsync(scopeIdCopy, excludeNodeId: nodeIdCopy, new
                            {
                                type = "peer_presence",
                                scopeId = scopeIdCopy,
                                nodeId = nodeIdCopy,
                                kind = "browser",
                                online = IsOnline(scopeIdCopy, nodeIdCopy),
                                lastSeenAt = nowUnix,
                                lastUserAgent = lastUa,
                                lastIp,
                                lastLocation = location
                            });
                        }
                    }
                    catch { /* Best-effort telemetry & GeoIP enrichment */ }
                });
            }

            scopePeers = await db.ScopeNodes.AsNoTracking()
                .Where(x => x.ScopeId == auth.ScopeId && (x.ExpiresAt == null || x.ExpiresAt > nowUnix))
                .OrderBy(x => x.CreatedAt).ThenBy(x => x.Id)
                .ToListAsync(http.RequestAborted);

            current = new NodeSocket(new NodeKey(auth.ScopeId!, auth.NodeId!), nodeEntity.Kind, peer);
            lock (_gate)
            {
                if (!_nodes.TryGetValue(current.Key, out var list))
                {
                    list = [];
                    _nodes[current.Key] = list;
                }
                if (string.Equals(current.Kind, "browser", StringComparison.Ordinal))
                {
                    list.Add(current);
                    while (list.Count > MaximumTabsPerBrowserNode)
                    {
                        replaced.Add(list[0]);
                        list.RemoveAt(0);
                    }
                }
                else
                {
                    replaced.AddRange(list);
                    list.Clear();
                    list.Add(current);
                }
            }
        }
        finally
        {
            _registrationGate.Release();
        }

        foreach (var previous in replaced)
        {
            DetachNodeConnections(previous);
            await previous.Peer.DisposeAsync();
        }

        var writeTask = current.Peer.WriteLoopAsync();
        try
        {
            var readyPeers = scopePeers.Select(p => BuildPeerDto(p, IsOnline(p.ScopeId, p.Id), GetPresence(p.ScopeId, p.Id))).ToArray();
            await current.Peer.SendAsync(JsonSerializer.SerializeToUtf8Bytes(new
            {
                type = "ready",
                scopeId = scopeEntity.Id,
                nodeId = nodeEntity.Id,
                kind = nodeEntity.Kind,
                scopeRecord = scopeEntity.Record,
                epoch = scopeEntity.Epoch,
                revocationState = string.IsNullOrEmpty(scopeEntity.RevocationState) ? null : scopeEntity.RevocationState,
                revocationSig = string.IsNullOrEmpty(scopeEntity.RevocationSignature) ? null : scopeEntity.RevocationSignature,
                peers = readyPeers
            }, JsonOptions));

            if (auth.ConnectTarget is { } early && string.Equals(current.Kind, "browser", StringComparison.Ordinal))
            {
                await HandleConnectPeerCoreAsync(current, early.TargetNodeId, early.RequestId, relayOnly: false, responderRelayOnly: false, directOnly: early.DirectOnly);
            }

            await BroadcastToScopeAsync(current.Key.ScopeId, excludeNodeId: current.Key.NodeId, new
            {
                type = "peer_presence",
                scopeId = current.Key.ScopeId,
                nodeId = current.Key.NodeId,
                kind = current.Kind,
                online = true,
                record = nodeEntity.Record,
                lastSeenAt = nodeEntity.LastSeenAt,
                lastUserAgent = nodeEntity.LastUserAgent,
                lastIp = nodeEntity.LastIp,
                lastLocation = nodeEntity.LastLocation
            });

            await ReceiveLoopAsync(current.Peer, async raw =>
            {
                await HandleNodeMessageAsync(current, raw, http.RequestAborted);
            }, http.RequestAborted);
        }
        catch (Exception ex) when (ex is WebSocketException or OperationCanceledException or JsonException or InvalidDataException or ObjectDisposedException or System.Threading.Channels.ChannelClosedException)
        {
            logger.LogDebug("Link v3 node socket ended ({Reason}).", ex.GetType().Name);
        }
        finally
        {
            var wentOffline = false;
            lock (_gate)
            {
                if (_nodes.TryGetValue(current.Key, out var list) && list.Remove(current))
                {
                    if (list.Count == 0)
                    {
                        _nodes.Remove(current.Key);
                        wentOffline = true;
                    }
                }
            }
            DetachNodeConnections(current);
            if (wentOffline)
            {
                var offlineAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                try
                {
                    using var offScope = scopes.CreateScope();
                    var offDb = offScope.ServiceProvider.GetRequiredService<ConnectDbContext>();
                    await offDb.ScopeNodes
                        .Where(x => x.ScopeId == current.Key.ScopeId && x.Id == current.Key.NodeId)
                        .ExecuteUpdateAsync(s => s.SetProperty(x => x.LastSeenAt, offlineAt));
                }
                catch { /* Best-effort lastSeenAt update */ }
                await BroadcastToScopeAsync(current.Key.ScopeId, excludeNodeId: current.Key.NodeId, new
                {
                    type = "peer_offline",
                    scopeId = current.Key.ScopeId,
                    nodeId = current.Key.NodeId,
                    lastSeenAt = offlineAt
                });
            }
            await current.Peer.DisposeAsync();
            await writeTask;
        }
    }

    public async Task BroadcastNodeJoinedAsync(ScopeNode node)
    {
        await BroadcastToScopeAsync(node.ScopeId, excludeNodeId: node.Id, new
        {
            type = "peer_joined",
            scopeId = node.ScopeId,
            peer = BuildPeerDto(node, IsOnline(node.ScopeId, node.Id), GetPresence(node.ScopeId, node.Id))
        });
    }

    public async Task BroadcastNodeRemovedAsync(string scopeId, string nodeId)
    {
        await BroadcastToScopeAsync(scopeId, excludeNodeId: nodeId, new
        {
            type = "peer_removed",
            scopeId,
            nodeId
        });
    }

    public async Task DisconnectNodeAsync(string scopeId, string nodeId)
    {
        List<NodeSocket>? kicked = null;
        await _registrationGate.WaitAsync();
        try
        {
            lock (_gate)
            {
                if (_nodes.Remove(new NodeKey(scopeId, nodeId), out var list))
                    kicked = list;
            }
        }
        finally
        {
            _registrationGate.Release();
        }
        await CloseNodeConnectionsAsync(new NodeKey(scopeId, nodeId));
        if (kicked is { Count: > 0 })
        {
            foreach (var node in kicked) await node.Peer.DisposeAsync();
            await BroadcastToScopeAsync(scopeId, excludeNodeId: nodeId, new
            {
                type = "peer_offline",
                scopeId,
                nodeId
            });
        }
    }

    public async Task ApplyRevocationAsync(string scopeId, IReadOnlyList<string> revokedNodeIds, long epoch, string stateB64, string sigB64)
    {
        var kicked = new List<NodeSocket>();
        await _registrationGate.WaitAsync();
        try
        {
            lock (_gate)
            {
                foreach (var nodeId in revokedNodeIds)
                {
                    if (_nodes.Remove(new NodeKey(scopeId, nodeId), out var list))
                        kicked.AddRange(list);
                }
            }
        }
        finally
        {
            _registrationGate.Release();
        }

        foreach (var nodeId in revokedNodeIds) await CloseNodeConnectionsAsync(new NodeKey(scopeId, nodeId));
        foreach (var node in kicked) await node.Peer.DisposeAsync();

        await BroadcastToScopeAsync(scopeId, excludeNodeId: null, new
        {
            type = "revocation",
            scopeId,
            epoch,
            state = stateB64,
            sig = sigB64
        });
    }

    private async Task HandleNodeMessageAsync(NodeSocket current, ReadOnlyMemory<byte> raw, CancellationToken ct)
    {
        using var parsed = JsonDocument.Parse(raw);
        var root = parsed.RootElement;
        if (root.ValueKind != JsonValueKind.Object || !TryString(root, "type", 32, out var type))
            throw new InvalidDataException("Invalid Link v3 message.");

        switch (type)
        {
            case "ping":
                await current.Peer.SendAsync(JsonSerializer.SerializeToUtf8Bytes(new { type = "pong" }, JsonOptions));
                return;

            case "presence":
                if (!TryString(root, "payload", LinkV3Protocol.MaximumPresenceLength * 2, out var payload)
                    || !LinkV3Protocol.IsOpaqueCiphertext(payload, LinkV3Protocol.MaximumPresenceLength))
                    throw new InvalidDataException("Invalid presence payload.");
                Volatile.Write(ref current.PresencePayload, payload);
                await BroadcastToScopeAsync(current.Key.ScopeId, excludeNodeId: current.Key.NodeId, new
                {
                    type = "peer_presence",
                    scopeId = current.Key.ScopeId,
                    nodeId = current.Key.NodeId,
                    kind = current.Kind,
                    online = true,
                    payload
                });
                return;

            case "record":
                if (!TryString(root, "record", LinkV3Protocol.MaximumRecordLength * 2, out var record)
                    || !LinkV3Protocol.IsOpaqueCiphertext(record, LinkV3Protocol.MaximumRecordLength))
                    throw new InvalidDataException("Invalid record ciphertext.");
                using (var dbScope = scopes.CreateScope())
                {
                    var db = dbScope.ServiceProvider.GetRequiredService<ConnectDbContext>();
                    await db.ScopeNodes
                        .Where(x => x.ScopeId == current.Key.ScopeId && x.Id == current.Key.NodeId)
                        .ExecuteUpdateAsync(s => s.SetProperty(x => x.Record, record!), ct);
                }
                await BroadcastToScopeAsync(current.Key.ScopeId, excludeNodeId: current.Key.NodeId, new
                {
                    type = "peer_presence",
                    scopeId = current.Key.ScopeId,
                    nodeId = current.Key.NodeId,
                    kind = current.Kind,
                    online = true,
                    record
                });
                return;

            case "connect_peer":
                await HandleConnectPeerAsync(current, root);
                return;

            case "offer":
            case "answer":
            case "candidate":
            case "state":
            case "close":
                await RelaySignalAsync(current, root, type!);
                return;

            default:
                throw new InvalidDataException("Unsupported Link v3 message type.");
        }
    }

    private async Task HandleConnectPeerAsync(NodeSocket initiator, JsonElement root)
    {
        var requestId = TryString(root, "requestId", 64, out var rid) ? rid : null;
        if (!TryString(root, "targetNodeId", 32, out var targetNodeId) || !LinkV3Protocol.IsHex32(targetNodeId))
        {
            await SendConnectErrorAsync(initiator, requestId, "invalid_target");
            return;
        }
        if (string.Equals(targetNodeId, initiator.Key.NodeId, StringComparison.Ordinal))
        {
            await SendConnectErrorAsync(initiator, requestId, "cannot_connect_self");
            return;
        }

        var relayOnly = root.TryGetProperty("relayOnly", out var ro) && ro.ValueKind == JsonValueKind.True;
        // For automatic recovery one TURN allocation at the host is sufficient.
        // Explicit relayOnly still restricts both peers.
        var responderRelayOnly = relayOnly || (root.TryGetProperty("responderRelayOnly", out var hostRelay) && hostRelay.ValueKind == JsonValueKind.True);
        var directOnly = root.TryGetProperty("directOnly", out var dOnly) && dOnly.ValueKind == JsonValueKind.True;
        if (responderRelayOnly && directOnly)
        {
            await SendConnectErrorAsync(initiator, requestId, "invalid_transport_mode");
            return;
        }

        await HandleConnectPeerCoreAsync(initiator, targetNodeId!, requestId, relayOnly, responderRelayOnly, directOnly);
    }

    private async Task HandleConnectPeerCoreAsync(NodeSocket initiator, string targetNodeId, string? requestId, bool relayOnly, bool responderRelayOnly, bool directOnly)
    {
        if (!LinkV3Protocol.IsHex32(targetNodeId) || string.Equals(targetNodeId, initiator.Key.NodeId, StringComparison.Ordinal))
        {
            await SendConnectErrorAsync(initiator, requestId, "invalid_target");
            return;
        }

        PeerConnection? connection = null;
        string? error = null;
        lock (_gate)
        {
            if (!IsCurrent(initiator))
            {
                error = "unauthorized";
            }
            else if (!_nodes.TryGetValue(new NodeKey(initiator.Key.ScopeId, targetNodeId!), out var responderList)
                || responderList.LastOrDefault(IsCurrentLocked) is not { } responder)
            {
                error = "peer_offline";
            }
            else if (_connections.Count >= MaximumTotalConnections)
            {
                error = "connection_service_limit";
            }
            else if (_connections.Values.Count(c => ReferenceEquals(c.Responder, responder) || ReferenceEquals(c.Initiator, responder)) >= MaximumConnectionsPerNode)
            {
                error = "connection_peer_limit";
            }
            else if (_connections.Values.Count(c => ReferenceEquals(c.Initiator, initiator)) >= MaximumConnectionsPerNode)
            {
                error = "connection_initiator_limit";
            }
            else
            {
                var id = Guid.NewGuid().ToString("N");
                var ice = iceFactory.Create(id, directOnly);
                if (responderRelayOnly && !ice.Any(x => x.Username is not null))
                {
                    error = "relay_unavailable";
                }
                else
                {
                    connection = new PeerConnection(id, initiator.Key.ScopeId, initiator, responder, ice, relayOnly, directOnly, DateTimeOffset.UtcNow.Add(ConnectionLifetime));
                    _connections[id] = connection;
                }
            }
        }

        if (connection is null)
        {
            await SendConnectErrorAsync(initiator, requestId, error ?? "connect_failed");
            return;
        }

        var initPayload = JsonSerializer.SerializeToUtf8Bytes(new
        {
            type = "peer_connect",
            requestId,
            scopeId = connection.ScopeId,
            connectionId = connection.Id,
            role = "initiator",
            peerNodeId = connection.Responder.Key.NodeId,
            iceServers = connection.IceServers,
            relayOnly = connection.RelayOnly,
            directOnly = connection.DirectOnly
        }, JsonOptions);

        var respPayload = JsonSerializer.SerializeToUtf8Bytes(new
        {
            type = "peer_connect",
            scopeId = connection.ScopeId,
            connectionId = connection.Id,
            role = "responder",
            peerNodeId = connection.Initiator.Key.NodeId,
            iceServers = connection.IceServers,
            relayOnly = responderRelayOnly,
            directOnly = connection.DirectOnly
        }, JsonOptions);

        try
        {
            await connection.Responder.Peer.SendAsync(respPayload);
            await connection.Initiator.Peer.SendAsync(initPayload);
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or System.Threading.Channels.ChannelClosedException)
        {
            await CloseConnectionAsync(connection.Id);
        }
    }

    private async Task RelaySignalAsync(NodeSocket sender, JsonElement root, string type)
    {
        if (!TryString(root, "connectionId", 32, out var connectionId)
            || !_connections.TryGetValue(connectionId!, out var connection))
            return;

        var fromInitiator = ReferenceEquals(connection.Initiator, sender);
        var fromResponder = ReferenceEquals(connection.Responder, sender);
        if (!fromInitiator && !fromResponder) return;

        var normalized = NormalizePeerSignal(root, type, connectionId!, fromInitiator);
        if (normalized is null) throw new InvalidDataException("Invalid peer signaling message.");

        var recipient = fromInitiator ? connection.Responder : connection.Initiator;
        var terminal = type == "close" || (type == "state" && root.TryGetProperty("state", out var st) && st.GetString() is "failed" or "closed" or "authentication-timeout");

        if (terminal)
        {
            lock (_gate) _connections.TryRemove(connection.Id, out _);
        }

        try
        {
            await recipient.Peer.SendAsync(normalized);
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or System.Threading.Channels.ChannelClosedException)
        {
            await CloseConnectionAsync(connection.Id);
        }
    }

    private static byte[]? NormalizePeerSignal(JsonElement root, string type, string connectionId, bool fromInitiator)
    {
        var message = new Dictionary<string, object?>
        {
            ["type"] = type,
            ["connectionId"] = connectionId
        };
        switch (type)
        {
            case "offer" when fromInitiator:
            case "answer" when !fromInitiator:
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
                message["state"] = state;
                break;
            case "close":
                break;
            default:
                return null;
        }
        return JsonSerializer.SerializeToUtf8Bytes(message, JsonOptions);
    }

    private static Task SendConnectErrorAsync(NodeSocket node, string? requestId, string error) =>
        node.Peer.SendAsync(JsonSerializer.SerializeToUtf8Bytes(new { type = "connect_error", requestId, error }, JsonOptions));

    private async Task BroadcastToScopeAsync(string scopeId, string? excludeNodeId, object message)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(message, JsonOptions);
        List<NodeSocket> targets = [];
        lock (_gate)
        {
            foreach (var (key, list) in _nodes)
            {
                if (!string.Equals(key.ScopeId, scopeId, StringComparison.Ordinal)) continue;
                if (excludeNodeId is not null && string.Equals(key.NodeId, excludeNodeId, StringComparison.Ordinal)) continue;
                foreach (var n in list)
                {
                    if (!n.Peer.Token.IsCancellationRequested) targets.Add(n);
                }
            }
        }

        foreach (var target in targets)
        {
            try { await target.Peer.SendAsync(bytes); }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or System.Threading.Channels.ChannelClosedException) { }
        }
    }

    private void DetachNodeConnections(NodeSocket node)
    {
        lock (_gate)
        {
            foreach (var connection in _connections.Values.Where(c => ReferenceEquals(c.Initiator, node) || ReferenceEquals(c.Responder, node)).ToArray())
            {
                if (!_connections.TryRemove(connection.Id, out _)) continue;
                if (_detached.Count >= MaximumDetachedConnections)
                    _detached.Remove(_detached.Values.MinBy(c => c.ExpiresAt)!.Id);
                _detached[connection.Id] = connection;
            }
        }
    }

    private async Task CloseNodeConnectionsAsync(NodeKey key)
    {
        var closing = new List<(string Id, NodeSocket[] Peers)>();
        lock (_gate)
        {
            foreach (var connection in _connections.Values.Concat(_detached.Values)
                         .Where(c => c.Initiator.Key == key || c.Responder.Key == key).ToArray())
            {
                _connections.TryRemove(connection.Id, out _);
                _detached.Remove(connection.Id);
                // The other side may have reconnected. Unknown connection IDs are ignored there.
                var other = connection.Initiator.Key == key ? connection.Responder.Key : connection.Initiator.Key;
                if (_nodes.TryGetValue(other, out var sockets)) closing.Add((connection.Id, sockets.ToArray()));
            }
        }
        foreach (var (id, peers) in closing)
        {
            var payload = JsonSerializer.SerializeToUtf8Bytes(new { type = "close", connectionId = id }, JsonOptions);
            foreach (var peer in peers) await TrySendAsync(peer, payload);
        }
    }

    private async Task CloseConnectionAsync(string id)
    {
        PeerConnection? connection;
        lock (_gate)
        {
            if (!_connections.TryRemove(id, out connection)) return;
        }
        var payload = JsonSerializer.SerializeToUtf8Bytes(new { type = "close", connectionId = connection.Id }, JsonOptions);
        await TrySendAsync(connection.Initiator, payload);
        await TrySendAsync(connection.Responder, payload);
    }

    private static async Task TrySendAsync(NodeSocket node, byte[] payload)
    {
        try { await node.Peer.SendAsync(payload); }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or System.Threading.Channels.ChannelClosedException) { }
    }

    private bool IsCurrent(NodeSocket node)
    {
        lock (_gate) return IsCurrentLocked(node);
    }

    private bool IsCurrentLocked(NodeSocket node) =>
        !node.Peer.Token.IsCancellationRequested
        && _nodes.TryGetValue(node.Key, out var list)
        && list.Contains(node);

    private static object BuildPeerDto(ScopeNode p, bool online, string? presence) => new
    {
        nodeId = p.Id,
        kind = p.Kind,
        nodePub = p.PublicKey,
        record = p.Record,
        grant = p.Grant,
        grantSig = p.GrantSignature,
        joinProof = p.JoinProof,
        joinSig = p.JoinSignature,
        createdAt = p.CreatedAt,
        expiresAt = p.ExpiresAt,
        lastSeenAt = p.LastSeenAt,
        lastUserAgent = p.LastUserAgent,
        lastIp = p.LastIp,
        lastLocation = p.LastLocation,
        online,
        presence
    };

    private static async Task<AuthPayload?> ReadAuthFrameAsync(SocketPeer peer, CancellationToken ct)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(4096);
        try
        {
            var length = 0;
            ValueWebSocketReceiveResult result;
            do
            {
                if (length >= 4096) throw new InvalidDataException("Auth frame too large.");
                result = await peer.Socket.ReceiveAsync(buffer.AsMemory(length, 4096 - length), ct);
                if (result.MessageType == WebSocketMessageType.Close) return null;
                if (result.MessageType != WebSocketMessageType.Text) throw new InvalidDataException("Auth frame must be text.");
                length += result.Count;
            } while (!result.EndOfMessage);

            using var doc = JsonDocument.Parse(buffer.AsMemory(0, length));
            var root = doc.RootElement;
            if (!TryString(root, "type", 16, out var type) || type != "auth") return null;
            if (!TryString(root, "scopeId", 32, out var scopeId)) return null;
            if (!TryString(root, "nodeId", 32, out var nodeId)) return null;
            if (!TryString(root, "nodeToken", 64, out var nodeToken)) return null;
            EarlyConnectPayload? connectTarget = null;
            if (root.TryGetProperty("connectTarget", out var ctEl) && ctEl.ValueKind == JsonValueKind.Object
                && TryString(ctEl, "targetNodeId", 32, out var targetNodeId) && LinkV3Protocol.IsHex32(targetNodeId)
                && TryString(ctEl, "requestId", 64, out var requestId) && !string.IsNullOrEmpty(requestId))
            {
                var directOnly = ctEl.TryGetProperty("directOnly", out var doEl) && doEl.ValueKind == JsonValueKind.True;
                connectTarget = new EarlyConnectPayload(targetNodeId!, requestId!, directOnly);
            }
            return new AuthPayload(scopeId, nodeId, nodeToken, connectTarget);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    private static async Task SendRawAsync(SocketPeer peer, object payload)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions);
        if (peer.Socket.State == WebSocketState.Open)
            await peer.Socket.SendAsync(bytes, WebSocketMessageType.Text, true, CancellationToken.None);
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
                    if (result.MessageType != WebSocketMessageType.Text) throw new InvalidDataException("Signaling message must be text.");
                    length += result.Count;
                } while (!result.EndOfMessage);
                await process(buffer.AsMemory(0, length));
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                var now = DateTimeOffset.UtcNow;
                lock (_gate)
                {
                    // Only the signaling route expires. An established tunnel continues.
                    foreach (var c in _connections.Values.Where(x => x.ExpiresAt <= now).ToArray())
                    {
                        _connections.TryRemove(c.Id, out _);
                        _detached[c.Id] = c;
                    }
                    foreach (var c in _detached.Values.Where(x => x.ExpiresAt.AddDays(7) <= now).ToArray())
                        _detached.Remove(c.Id);
                }

                await PruneExpiredTemporaryNodesAsync(now.ToUnixTimeSeconds(), stoppingToken);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
    }

    private async Task PruneExpiredTemporaryNodesAsync(long nowUnix, CancellationToken ct)
    {
        try
        {
            using var dbScope = scopes.CreateScope();
            var db = dbScope.ServiceProvider.GetRequiredService<ConnectDbContext>();
            var expired = await db.ScopeNodes.AsNoTracking()
                .Where(x => x.ExpiresAt != null && x.ExpiresAt <= nowUnix)
                .Select(x => new { x.ScopeId, x.Id })
                .ToListAsync(ct);
            if (expired.Count == 0) return;

            await db.ScopeNodes
                .Where(x => x.ExpiresAt != null && x.ExpiresAt <= nowUnix)
                .ExecuteDeleteAsync(ct);

            foreach (var item in expired)
            {
                await DisconnectNodeAsync(item.ScopeId, item.Id);
                await BroadcastToScopeAsync(item.ScopeId, excludeNodeId: item.Id, new
                {
                    type = "peer_removed",
                    scopeId = item.ScopeId,
                    nodeId = item.Id
                });
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogDebug("Temporary node prune skipped ({Reason}).", ex.GetType().Name);
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        List<NodeSocket> allNodes = [];
        lock (_gate)
        {
            foreach (var list in _nodes.Values) allNodes.AddRange(list);
            _nodes.Clear();
        }
        foreach (var node in allNodes) await node.Peer.DisposeAsync();
        await base.StopAsync(cancellationToken);
    }

    private static bool TryString(JsonElement root, string key, int max, out string? value)
    {
        value = null;
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty(key, out var property) || property.ValueKind != JsonValueKind.String) return false;
        value = property.GetString();
        return value is not null && value.Length <= max;
    }

    private readonly record struct NodeKey(string ScopeId, string NodeId);
    private sealed record EarlyConnectPayload(string TargetNodeId, string RequestId, bool DirectOnly);
    private sealed record AuthPayload(string? ScopeId, string? NodeId, string? NodeToken, EarlyConnectPayload? ConnectTarget = null);
    private sealed class NodeSocket(NodeKey key, string kind, SocketPeer peer)
    {
        public NodeKey Key { get; } = key;
        public string Kind { get; } = kind;
        public SocketPeer Peer { get; } = peer;
        public string? PresencePayload;
    }
    private sealed class PeerConnection(string id, string scopeId, NodeSocket initiator, NodeSocket responder, IceServer[] iceServers, bool relayOnly, bool directOnly, DateTimeOffset expiresAt)
    {
        public string Id { get; } = id;
        public string ScopeId { get; } = scopeId;
        public NodeSocket Initiator { get; } = initiator;
        public NodeSocket Responder { get; } = responder;
        public IceServer[] IceServers { get; } = iceServers;
        public bool RelayOnly { get; } = relayOnly;
        public bool DirectOnly { get; } = directOnly;
        public DateTimeOffset ExpiresAt { get; } = expiresAt;
    }
}
