using System.Net;
using System.Net.Http.Json;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Connect.Server.Data;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;

namespace Connect.Server.Tests;

public sealed partial class BackendTests
{
    [Fact]
    public async Task ScopeV3LifecycleInviteJoinPresenceSignalingAndRevocationWorkEndToEnd()
    {
        await using var app = await TestApp.StartAsync();
        var origin = TestApp.Origin;
        using var scope = new TestScope(origin);

        // 1. Create scope
        var createResp = await scope.CreateAsync(app.Client);
        Assert.Equal(HttpStatusCode.OK, createResp.StatusCode);

        // 2. Register invite & enroll two nodes (boxA, boxB)
        var inviteA = await scope.CreateInviteAsync(app.Client, "box");
        var boxA = await scope.JoinNodeAsync(app.Client, inviteA, "box", "MacBook");

        // Replay of used invite must fail with 410 Gone
        var replay = await scope.TryJoinNodeRawAsync(app.Client, inviteA, "box", "Rogue");
        Assert.Equal(HttpStatusCode.Gone, replay.StatusCode);

        var inviteB = await scope.CreateInviteAsync(app.Client, "box");
        var boxB = await scope.JoinNodeAsync(app.Client, inviteB, "box", "LinuxPC");

        // 3. Connect both nodes to /ws/v3/node
        using var wsA = await ConnectNodeWsAsync(app, scope.ScopeId, boxA);
        var readyA = await ReceiveJsonAsync(wsA);
        Assert.Equal("ready", readyA.GetProperty("type").GetString());
        Assert.Equal(2, readyA.GetProperty("peers").GetArrayLength());

        await SendJsonAsync(wsA, new { type = "ping" });
        Assert.Equal("pong", (await ReceiveJsonAsync(wsA)).GetProperty("type").GetString());

        using var wsB = await ConnectNodeWsAsync(app, scope.ScopeId, boxB);
        var readyB = await ReceiveJsonAsync(wsB);
        Assert.Equal("ready", readyB.GetProperty("type").GetString());

        // Box A receives peer_presence when Box B comes online
        var onlineNotif = await ReceiveJsonAsync(wsA);
        Assert.Equal("peer_presence", onlineNotif.GetProperty("type").GetString());
        Assert.Equal(boxB.NodeId, onlineNotif.GetProperty("nodeId").GetString());
        Assert.True(onlineNotif.GetProperty("online").GetBoolean());

        // 4. Box B pushes encrypted presence summary -> Box A receives it
        var presenceCipher = TestScope.EncryptOpaque(scope.MetaKey, $"tlbx-link/v3/presence|{origin}|{scope.ScopeId}|{boxB.NodeId}", """{"sessions":[{"id":"s1","name":"codex"}]}""");
        await SendJsonAsync(wsB, new { type = "presence", payload = presenceCipher });
        var presenceEvent = await ReceiveJsonAsync(wsA);
        Assert.Equal("peer_presence", presenceEvent.GetProperty("type").GetString());
        Assert.Equal(presenceCipher, presenceEvent.GetProperty("payload").GetString());

        await SendJsonAsync(wsA, new { type = "connect_peer", targetNodeId = boxB.NodeId, responderRelayOnly = true, directOnly = true });
        Assert.Equal("invalid_transport_mode", (await ReceiveJsonAsync(wsA)).GetProperty("error").GetString());
        foreach (var both in new[] { false, true })
        {
            await SendJsonAsync(wsA, new { type = "connect_peer", targetNodeId = boxB.NodeId, responderRelayOnly = !both, relayOnly = both });
            var initiator = await ReceiveJsonAsync(wsA);
            var responder = await ReceiveJsonAsync(wsB);
            Assert.Equal(both, initiator.GetProperty("relayOnly").GetBoolean());
            Assert.True(responder.GetProperty("relayOnly").GetBoolean());
            await SendJsonAsync(wsA, new { type = "close", connectionId = initiator.GetProperty("connectionId").GetString() });
            Assert.Equal("close", (await ReceiveJsonAsync(wsB)).GetProperty("type").GetString());
        }

        // 5. Box A initiates on-demand WebRTC signaling to Box B
        await SendJsonAsync(wsA, new { type = "connect_peer", requestId = "req-1", targetNodeId = boxB.NodeId });
        var connA = await ReceiveJsonAsync(wsA);
        var connB = await ReceiveJsonAsync(wsB);
        Assert.Equal("peer_connect", connA.GetProperty("type").GetString());
        Assert.Equal("initiator", connA.GetProperty("role").GetString());
        Assert.Equal("req-1", connA.GetProperty("requestId").GetString());
        Assert.Equal("peer_connect", connB.GetProperty("type").GetString());
        Assert.Equal("responder", connB.GetProperty("role").GetString());
        var connId = connA.GetProperty("connectionId").GetString()!;
        Assert.Equal(connId, connB.GetProperty("connectionId").GetString());

        // Relay offer & answer
        await SendJsonAsync(wsA, new { type = "offer", connectionId = connId, sdp = "v=0\r\no=a" });
        var relayedOffer = await ReceiveJsonAsync(wsB);
        Assert.Equal("offer", relayedOffer.GetProperty("type").GetString());
        Assert.Equal("v=0\r\no=a", relayedOffer.GetProperty("sdp").GetString());

        await SendJsonAsync(wsB, new { type = "answer", connectionId = connId, sdp = "v=0\r\no=b" });
        var relayedAnswer = await ReceiveJsonAsync(wsA);
        Assert.Equal("answer", relayedAnswer.GetProperty("type").GetString());
        Assert.Equal("v=0\r\no=b", relayedAnswer.GetProperty("sdp").GetString());

        // Signaling loss leaves the established tunnel alone, for both peers.
        wsB.Abort();
        var offline = await ReceiveJsonAsync(wsA);
        Assert.Equal("peer_offline", offline.GetProperty("type").GetString());
        using var wsB3 = await ConnectNodeWsAsync(app, scope.ScopeId, boxB);
        Assert.Equal("ready", (await ReceiveJsonAsync(wsB3)).GetProperty("type").GetString());
        Assert.Equal("peer_presence", (await ReceiveJsonAsync(wsA)).GetProperty("type").GetString());

        // 6. Revoke Box B -> Box B is disconnected immediately, Box A receives close + signed revocation
        var revokeResp = await scope.RevokeAsync(app.Client, epoch: 1, [boxB.NodeId]);
        Assert.Equal(HttpStatusCode.OK, revokeResp.StatusCode);

        // Stale epoch must be rejected
        var staleResp = await scope.RevokeAsync(app.Client, epoch: 1, [boxB.NodeId]);
        Assert.Equal(HttpStatusCode.Conflict, staleResp.StatusCode);

        // Box A receives the revocation broadcast. The tunnel closes although its signaling was lost before.
        JsonElement? revEvent = null;
        var closed = false;
        for (var i = 0; i < 4; i++)
        {
            var msg = await ReceiveJsonAsync(wsA);
            closed |= msg.GetProperty("type").GetString() == "close" && msg.GetProperty("connectionId").GetString() == connId;
            if (msg.GetProperty("type").GetString() == "revocation") { revEvent = msg; break; }
        }
        Assert.NotNull(revEvent);
        Assert.True(closed);
        Assert.Equal(1, revEvent.Value.GetProperty("epoch").GetInt64());

        // Revoked Box B can no longer authenticate on /ws/v3/node
        using var wsB2 = await ConnectNodeWsAsync(app, scope.ScopeId, boxB);
        var err = await ReceiveJsonAsync(wsB2);
        Assert.Equal("error", err.GetProperty("type").GetString());
        Assert.Equal("unauthorized", err.GetProperty("error").GetString());
    }

    [Fact]
    public async Task PairingRendezvousTemporarySessionAndVaultWorkZeroKnowledge()
    {
        await using var app = await TestApp.StartAsync();
        var origin = TestApp.Origin;

        // 1. Pairing rendezvous: create -> lookup -> approve -> single-use poll
        using var waiterKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var approverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var waiterPub = WebEncoders.Base64UrlEncode(TestScope.ExportUncompressed(waiterKey));
        var approverPub = WebEncoders.Base64UrlEncode(TestScope.ExportUncompressed(approverKey));

        var createResp = await app.Client.PostAsJsonAsync("/api/v3/pairing", new
        {
            waiterPub,
            mode = "temporary",
            deviceHint = "Chrome · Windows (Private)"
        });
        Assert.Equal(HttpStatusCode.OK, createResp.StatusCode);
        var created = await createResp.Content.ReadFromJsonAsync<JsonElement>();
        var code = created.GetProperty("code").GetString()!;
        var pollSecret = created.GetProperty("pollSecret").GetString()!;
        Assert.Matches(@"^[A-Z2-9]{4}-[A-Z2-9]{4}$", code);

        // Wrong poll secret rejected with 401
        var badPoll = await app.Client.PostAsJsonAsync($"/api/v3/pairing/{code}/poll", new { pollSecret = new string('0', 64) });
        Assert.Equal(HttpStatusCode.Unauthorized, badPoll.StatusCode);

        // Lookup by approver (case/hyphen insensitive)
        var lookupResp = await app.Client.GetAsync($"/api/v3/pairing/{code.Replace("-", "").ToLowerInvariant()}");
        Assert.Equal(HttpStatusCode.OK, lookupResp.StatusCode);
        var lookup = await lookupResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("pending", lookup.GetProperty("status").GetString());
        Assert.Equal(waiterPub, lookup.GetProperty("waiterPub").GetString());

        // Approve with opaque AES-GCM ciphertext
        var ct = TestScope.EncryptOpaque(RandomNumberGenerator.GetBytes(32), $"tlbx-link/v3/pair|{origin}|{code}", """{"v":3,"temporary":true}""");
        var approveResp = await app.Client.PostAsJsonAsync($"/api/v3/pairing/{code}/approve", new { approverPub, ciphertext = ct });
        Assert.Equal(HttpStatusCode.OK, approveResp.StatusCode);

        // Duplicate approve rejected with 409
        var dupApprove = await app.Client.PostAsJsonAsync($"/api/v3/pairing/{code}/approve", new { approverPub, ciphertext = ct });
        Assert.Equal(HttpStatusCode.Conflict, dupApprove.StatusCode);

        // Waiter polls -> receives ciphertext and slot is consumed (single-use)
        var pollResp = await app.Client.PostAsJsonAsync($"/api/v3/pairing/{code}/poll", new { pollSecret });
        Assert.Equal(HttpStatusCode.OK, pollResp.StatusCode);
        var pollData = await pollResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("approved", pollData.GetProperty("status").GetString());
        Assert.Equal(ct, pollData.GetProperty("ciphertext").GetString());

        var secondPoll = await app.Client.PostAsJsonAsync($"/api/v3/pairing/{code}/poll", new { pollSecret });
        Assert.Equal(HttpStatusCode.NotFound, secondPoll.StatusCode);

        // 2. Zero-knowledge vault: signed PUT -> GET -> wrong-key reject -> signed DELETE
        using var vaultKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var rogueKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var vaultId = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        var vaultPub = WebEncoders.Base64UrlEncode(TestScope.ExportUncompressed(vaultKey));
        var putProof = JsonSerializer.SerializeToUtf8Bytes(new { v = 3, origin, vaultId, issuedAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds() });
        var putSig = TestScope.Sign(vaultKey, "tlbx-link/v3/vault-put|", putProof);
        var vaultCt = TestScope.EncryptOpaque(RandomNumberGenerator.GetBytes(32), $"tlbx-link/v3/vault|{origin}|{vaultId}", """{"recoveryKeys":["tlbx-s3-test"]}""");

        var putResp = await app.Client.PutAsJsonAsync($"/api/v3/vault/{vaultId}", new
        {
            authPub = vaultPub,
            ciphertext = vaultCt,
            proof = WebEncoders.Base64UrlEncode(putProof),
            sig = WebEncoders.Base64UrlEncode(putSig)
        });
        Assert.Equal(HttpStatusCode.OK, putResp.StatusCode);

        var getResp = await app.Client.GetAsync($"/api/v3/vault/{vaultId}");
        Assert.Equal(HttpStatusCode.OK, getResp.StatusCode);
        Assert.Equal(vaultCt, (await getResp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("ciphertext").GetString());

        // Rogue key overwrite rejected
        var roguePub = WebEncoders.Base64UrlEncode(TestScope.ExportUncompressed(rogueKey));
        var rogueSig = TestScope.Sign(rogueKey, "tlbx-link/v3/vault-put|", putProof);
        var roguePut = await app.Client.PutAsJsonAsync($"/api/v3/vault/{vaultId}", new
        {
            authPub = roguePub,
            ciphertext = vaultCt,
            proof = WebEncoders.Base64UrlEncode(putProof),
            sig = WebEncoders.Base64UrlEncode(rogueSig)
        });
        Assert.Equal(HttpStatusCode.Forbidden, roguePut.StatusCode);

        var delSig = TestScope.Sign(vaultKey, "tlbx-link/v3/vault-delete|", putProof);
        using var delReq = new HttpRequestMessage(HttpMethod.Delete, $"/api/v3/vault/{vaultId}")
        {
            Content = JsonContent.Create(new { proof = WebEncoders.Base64UrlEncode(putProof), sig = WebEncoders.Base64UrlEncode(delSig) })
        };
        var delResp = await app.Client.SendAsync(delReq);
        Assert.Equal(HttpStatusCode.NoContent, delResp.StatusCode);

        // 3. Key Courier (Schlüssel-Wasserträger): zero-knowledge single-use dropbox
        var courierCt = TestScope.EncryptOpaque(RandomNumberGenerator.GetBytes(32), $"tlbx-link/v3/courier|{origin}", """{"v":3,"kind":"box","inviteToken":"tlbx-i3-demo"}""");
        var courierCreate = await app.Client.PostAsJsonAsync("/api/v3/pairing/courier", new { ciphertext = courierCt });
        Assert.Equal(HttpStatusCode.OK, courierCreate.StatusCode);
        var courierCode = (await courierCreate.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("code").GetString()!;

        var pickup1 = await app.Client.PostAsync($"/api/v3/pairing/courier/{courierCode}/pickup", null);
        Assert.Equal(HttpStatusCode.OK, pickup1.StatusCode);
        Assert.Equal(courierCt, (await pickup1.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("ciphertext").GetString());

        // Single-use: second pickup must return 404
        var pickup2 = await app.Client.PostAsync($"/api/v3/pairing/courier/{courierCode}/pickup", null);
        Assert.Equal(HttpStatusCode.NotFound, pickup2.StatusCode);
    }

    [Fact]
    public async Task ScopeV3ScopesAreStrictlyIsolatedFromEachOther()
    {
        await using var app = await TestApp.StartAsync();
        var origin = TestApp.Origin;
        using var privatScope = new TestScope(origin);
        using var arbeitScope = new TestScope(origin);

        Assert.Equal(HttpStatusCode.OK, (await privatScope.CreateAsync(app.Client)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await arbeitScope.CreateAsync(app.Client)).StatusCode);

        var privInvite = await privatScope.CreateInviteAsync(app.Client, "box");
        var workInvite = await arbeitScope.CreateInviteAsync(app.Client, "box");
        var privBox = await privatScope.JoinNodeAsync(app.Client, privInvite, "box", "PrivatePC");
        var workBox = await arbeitScope.JoinNodeAsync(app.Client, workInvite, "box", "WorkLaptop");

        using var wsPriv = await ConnectNodeWsAsync(app, privatScope.ScopeId, privBox);
        using var wsWork = await ConnectNodeWsAsync(app, arbeitScope.ScopeId, workBox);
        var readyPriv = await ReceiveJsonAsync(wsPriv);
        _ = await ReceiveJsonAsync(wsWork);

        // PrivatePC only sees itself, never WorkLaptop
        Assert.Single(readyPriv.GetProperty("peers").EnumerateArray());

        // Attempting to connect across scopes must fail with peer_offline
        await SendJsonAsync(wsPriv, new { type = "connect_peer", requestId = "cross-1", targetNodeId = workBox.NodeId });
        var resp = await ReceiveJsonAsync(wsPriv);
        Assert.Equal("connect_error", resp.GetProperty("type").GetString());
        Assert.Equal("peer_offline", resp.GetProperty("error").GetString());
    }

    private static async Task<WebSocket> ConnectNodeWsAsync(TestApp app, string scopeId, TestNode node)
    {
        var client = app.App.GetTestServer().CreateWebSocketClient();
        var wsUri = new Uri(TestApp.Origin.Replace("https://", "wss://", StringComparison.Ordinal) + "/ws/v3/node");
        var ws = await client.ConnectAsync(wsUri, CancellationToken.None);
        await SendJsonAsync(ws, new { type = "auth", scopeId, nodeId = node.NodeId, nodeToken = node.NodeToken });
        return ws;
    }

    private static Task SendJsonAsync(WebSocket ws, object payload) =>
        ws.SendAsync(JsonSerializer.SerializeToUtf8Bytes(payload), WebSocketMessageType.Text, true, CancellationToken.None);

    private static async Task<JsonElement> ReceiveJsonAsync(WebSocket ws)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var buffer = new byte[32 * 1024];
        var total = 0;
        ValueWebSocketReceiveResult result;
        do
        {
            result = await ws.ReceiveAsync(buffer.AsMemory(total), cts.Token);
            total += result.Count;
        } while (!result.EndOfMessage);
        using var doc = JsonDocument.Parse(buffer.AsMemory(0, total));
        return doc.RootElement.Clone();
    }

    private sealed class TestScope : IDisposable
    {
        private readonly ECDsa _admin = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        public string Origin { get; }
        public byte[] AdminPub { get; }
        public string AdminPubB64 { get; }
        public string ScopeId { get; }
        public byte[] MetaKey { get; } = RandomNumberGenerator.GetBytes(32);

        public TestScope(string origin)
        {
            Origin = origin;
            AdminPub = ExportUncompressed(_admin);
            AdminPubB64 = WebEncoders.Base64UrlEncode(AdminPub);
            ScopeId = LinkV3Protocol.ComputeScopeId(origin, AdminPub);
        }

        public Task<HttpResponseMessage> CreateAsync(HttpClient http)
        {
            var proof = JsonSerializer.SerializeToUtf8Bytes(new
            {
                v = 3, origin = Origin, scopeId = ScopeId, issuedAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
            });
            var sig = Sign(_admin, "tlbx-link/v3/create-scope|", proof);
            var record = EncryptOpaque(MetaKey, $"tlbx-link/v3/scope-record|{Origin}|{ScopeId}", """{"name":"TestScope"}""");
            return http.PostAsJsonAsync("/api/v3/scopes", new
            {
                scopeId = ScopeId,
                scopePub = AdminPubB64,
                record,
                createProof = WebEncoders.Base64UrlEncode(proof),
                createSig = WebEncoders.Base64UrlEncode(sig)
            });
        }

        public async Task<TestInvite> CreateInviteAsync(HttpClient http, string kind)
        {
            var inviteKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var inviteId = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
            var grant = JsonSerializer.SerializeToUtf8Bytes(new
            {
                v = 3,
                origin = Origin,
                scopeId = ScopeId,
                inviteId,
                invitePub = WebEncoders.Base64UrlEncode(ExportUncompressed(inviteKey)),
                kind,
                expiresAt = DateTimeOffset.UtcNow.AddMinutes(15).ToUnixTimeSeconds()
            });
            var grantSig = Sign(_admin, "tlbx-link/v3/invite|", grant);
            var resp = await http.PostAsJsonAsync($"/api/v3/scopes/{ScopeId}/invites", new
            {
                grant = WebEncoders.Base64UrlEncode(grant),
                grantSig = WebEncoders.Base64UrlEncode(grantSig)
            });
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            return new TestInvite(inviteId, inviteKey, WebEncoders.Base64UrlEncode(grant), WebEncoders.Base64UrlEncode(grantSig));
        }

        public async Task<TestNode> JoinNodeAsync(HttpClient http, TestInvite invite, string kind, string name)
        {
            var nodeKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var nodePub = ExportUncompressed(nodeKey);
            var nodeId = LinkV3Protocol.ComputeNodeId(Origin, ScopeId, nodePub);
            var nodeToken = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
            var resp = await SendJoinAsync(http, invite, nodeId, nodePub, nodeToken, kind, name);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            return new TestNode(nodeId, nodeToken, nodeKey);
        }

        public Task<HttpResponseMessage> TryJoinNodeRawAsync(HttpClient http, TestInvite invite, string kind, string name)
        {
            using var nodeKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var nodePub = ExportUncompressed(nodeKey);
            var nodeId = LinkV3Protocol.ComputeNodeId(Origin, ScopeId, nodePub);
            var nodeToken = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
            return SendJoinAsync(http, invite, nodeId, nodePub, nodeToken, kind, name);
        }

        private Task<HttpResponseMessage> SendJoinAsync(HttpClient http, TestInvite invite, string nodeId, byte[] nodePub, string nodeToken, string kind, string name)
        {
            var nodePubB64 = WebEncoders.Base64UrlEncode(nodePub);
            var joinProof = JsonSerializer.SerializeToUtf8Bytes(new
            {
                v = 3,
                origin = Origin,
                scopeId = ScopeId,
                inviteId = invite.InviteId,
                nodeId,
                nodePub = nodePubB64,
                kind,
                issuedAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
            });
            var joinSig = Sign(invite.Key, "tlbx-link/v3/join|", joinProof);
            var record = EncryptOpaque(MetaKey, $"tlbx-link/v3/record|{Origin}|{ScopeId}|{nodeId}", JsonSerializer.Serialize(new { name, kind }));
            return http.PostAsJsonAsync($"/api/v3/scopes/{ScopeId}/nodes/join", new
            {
                inviteId = invite.InviteId,
                nodeId,
                nodePub = nodePubB64,
                nodeToken,
                kind,
                record,
                grant = invite.GrantB64,
                grantSig = invite.GrantSigB64,
                joinProof = WebEncoders.Base64UrlEncode(joinProof),
                joinSig = WebEncoders.Base64UrlEncode(joinSig)
            });
        }

        public Task<HttpResponseMessage> RevokeAsync(HttpClient http, long epoch, string[] revokedNodeIds)
        {
            var state = JsonSerializer.SerializeToUtf8Bytes(new
            {
                v = 3,
                origin = Origin,
                scopeId = ScopeId,
                epoch,
                revokedNodeIds,
                issuedAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
            });
            var sig = Sign(_admin, "tlbx-link/v3/revocation|", state);
            return http.PostAsJsonAsync($"/api/v3/scopes/{ScopeId}/revocations", new
            {
                state = WebEncoders.Base64UrlEncode(state),
                sig = WebEncoders.Base64UrlEncode(sig)
            });
        }

        public static byte[] ExportUncompressed(ECDsa key)
        {
            var p = key.ExportParameters(false);
            var raw = new byte[65];
            raw[0] = 0x04;
            p.Q.X!.CopyTo(raw, 1);
            p.Q.Y!.CopyTo(raw, 33);
            return raw;
        }

        public static byte[] Sign(ECDsa key, string domainPrefix, byte[] payload)
        {
            var prefix = Encoding.UTF8.GetBytes(domainPrefix);
            var msg = new byte[prefix.Length + payload.Length];
            prefix.CopyTo(msg, 0);
            payload.CopyTo(msg, prefix.Length);
            return key.SignData(msg, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }

        public static string EncryptOpaque(byte[] key, string aad, string json)
        {
            var iv = RandomNumberGenerator.GetBytes(12);
            var pt = Encoding.UTF8.GetBytes(json);
            var ct = new byte[pt.Length];
            var tag = new byte[16];
            using var aes = new AesGcm(key, 16);
            aes.Encrypt(iv, pt, ct, tag, Encoding.UTF8.GetBytes(aad));
            var outBytes = new byte[12 + ct.Length + 16];
            iv.CopyTo(outBytes, 0);
            ct.CopyTo(outBytes, 12);
            tag.CopyTo(outBytes, 12 + ct.Length);
            return WebEncoders.Base64UrlEncode(outBytes);
        }

        public void Dispose() => _admin.Dispose();
    }

    private sealed record TestInvite(string InviteId, ECDsa Key, string GrantB64, string GrantSigB64);
    private sealed record TestNode(string NodeId, string NodeToken, ECDsa Key);
}
