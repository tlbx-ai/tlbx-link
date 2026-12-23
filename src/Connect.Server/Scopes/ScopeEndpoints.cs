using System.Text.Json;
using System.Text.Json.Serialization;
using Connect.Server.Data;
using Connect.Server.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Connect.Server.Scopes;

/// <summary>Link v3 Scope lifecycle, invite registration, node enrollment, revocation, and WebSocket endpoints.</summary>
public static class ScopeEndpoints
{
    public static void MapScopeEndpoints(this WebApplication app)
    {
        // Create an isolated Scope. Proves possession of the scope admin private key via createSig.
        app.MapPost("/api/v3/scopes", async (CreateScopeRequest request, HttpContext http, ConnectDbContext db,
            AuthGates gates, IOptions<ConnectOptions> options, TimeProvider clock) =>
        {
            if (!SecurityPolicy.HostCaller(http.Request, options.Value))
                return Results.Json(new { error = "invalid_origin" }, statusCode: 403);

            var origin = options.Value.PublicOrigin;
            var scopePub = LinkV3Protocol.DecodeP256PublicKey(request.ScopePub);
            var createProofBytes = LinkV3Protocol.DecodeB64Url(request.CreateProof, LinkV3Protocol.MaximumPayloadLength);
            var createSig = LinkV3Protocol.DecodeP256Signature(request.CreateSig);
            if (scopePub is null || createProofBytes is null || createSig is null
                || !LinkV3Protocol.IsHex32(request.ScopeId)
                || !LinkV3Protocol.IsOpaqueCiphertext(request.Record, LinkV3Protocol.MaximumRecordLength))
                return Results.BadRequest(new { error = "invalid_scope_request" });

            var expectedScopeId = LinkV3Protocol.ComputeScopeId(origin, scopePub);
            if (!string.Equals(expectedScopeId, request.ScopeId, StringComparison.Ordinal))
                return Results.BadRequest(new { error = "scope_id_mismatch" });

            if (!LinkV3Protocol.VerifyDomainSignature(scopePub, "tlbx-link/v3/create-scope|", createProofBytes, createSig))
                return Results.Json(new { error = "invalid_signature" }, statusCode: 401);

            if (!LinkV3Protocol.TryParseJsonObject(createProofBytes, out var doc) || doc is null)
                return Results.BadRequest(new { error = "invalid_create_proof" });
            using (doc)
            {
                var root = doc.RootElement;
                if (!LinkV3Protocol.TryGetInt64(root, "v", out var version) || version != 3
                    || !LinkV3Protocol.TryGetString(root, "origin", out var proofOrigin) || !string.Equals(proofOrigin, origin, StringComparison.Ordinal)
                    || !LinkV3Protocol.TryGetString(root, "scopeId", out var proofScopeId) || !string.Equals(proofScopeId, expectedScopeId, StringComparison.Ordinal)
                    || !LinkV3Protocol.TryGetInt64(root, "issuedAt", out var issuedAt))
                    return Results.BadRequest(new { error = "invalid_create_proof" });

                var now = clock.GetUtcNow().ToUnixTimeSeconds();
                if (Math.Abs(now - issuedAt) > 300)
                    return Results.BadRequest(new { error = "stale_create_proof" });
            }

            await gates.RegistrationGate.WaitAsync(http.RequestAborted);
            try
            {
                var existing = await db.Scopes.SingleOrDefaultAsync(x => x.Id == expectedScopeId, http.RequestAborted);
                if (existing is not null)
                {
                    if (!string.Equals(existing.AdminPublicKey, request.ScopePub, StringComparison.Ordinal))
                        return Results.Conflict(new { error = "scope_conflict" });
                    existing.Record = request.Record!;
                    await db.SaveChangesAsync(http.RequestAborted);
                    return Results.Ok(new { scopeId = existing.Id, epoch = existing.Epoch, created = false });
                }

                db.Scopes.Add(new LinkScope
                {
                    Id = expectedScopeId,
                    AdminPublicKey = request.ScopePub!,
                    Record = request.Record!,
                    Epoch = 0,
                    RevocationState = "",
                    RevocationSignature = "",
                    CreatedAt = clock.GetUtcNow().ToUnixTimeSeconds()
                });
                await db.SaveChangesAsync(http.RequestAborted);
                return Results.Ok(new { scopeId = expectedScopeId, epoch = 0L, created = true });
            }
            finally
            {
                gates.RegistrationGate.Release();
            }
        }).RequireRateLimiting("device");

        // Register a single-use, time-limited invite signed by the scope admin key.
        app.MapPost("/api/v3/scopes/{scopeId}/invites", async (string scopeId, CreateInviteRequest request, HttpContext http,
            ConnectDbContext db, AuthGates gates, IOptions<ConnectOptions> options, TimeProvider clock) =>
        {
            if (!SecurityPolicy.HostCaller(http.Request, options.Value))
                return Results.Json(new { error = "invalid_origin" }, statusCode: 403);
            if (!LinkV3Protocol.IsHex32(scopeId))
                return Results.BadRequest(new { error = "invalid_scope_id" });

            var origin = options.Value.PublicOrigin;
            var grantBytes = LinkV3Protocol.DecodeB64Url(request.Grant, LinkV3Protocol.MaximumPayloadLength);
            var grantSig = LinkV3Protocol.DecodeP256Signature(request.GrantSig);
            if (grantBytes is null || grantSig is null)
                return Results.BadRequest(new { error = "invalid_invite_request" });

            var scope = await db.Scopes.AsNoTracking().SingleOrDefaultAsync(x => x.Id == scopeId, http.RequestAborted);
            if (scope is null) return Results.NotFound(new { error = "scope_not_found" });

            var scopePub = LinkV3Protocol.DecodeP256PublicKey(scope.AdminPublicKey);
            if (scopePub is null || !LinkV3Protocol.VerifyDomainSignature(scopePub, "tlbx-link/v3/invite|", grantBytes, grantSig))
                return Results.Json(new { error = "invalid_signature" }, statusCode: 401);

            string inviteId, kind;
            long expiresAt;
            if (!LinkV3Protocol.TryParseJsonObject(grantBytes, out var doc) || doc is null)
                return Results.BadRequest(new { error = "invalid_grant" });
            using (doc)
            {
                var root = doc.RootElement;
                if (!LinkV3Protocol.TryGetInt64(root, "v", out var version) || version != 3
                    || !LinkV3Protocol.TryGetString(root, "origin", out var grantOrigin) || !string.Equals(grantOrigin, origin, StringComparison.Ordinal)
                    || !LinkV3Protocol.TryGetString(root, "scopeId", out var grantScopeId) || !string.Equals(grantScopeId, scopeId, StringComparison.Ordinal)
                    || !LinkV3Protocol.TryGetString(root, "inviteId", out inviteId) || !LinkV3Protocol.IsHex32(inviteId)
                    || !LinkV3Protocol.TryGetString(root, "invitePub", out var invitePubStr) || LinkV3Protocol.DecodeP256PublicKey(invitePubStr) is null
                    || !LinkV3Protocol.TryGetString(root, "kind", out kind) || !LinkV3Protocol.IsInviteKind(kind)
                    || !LinkV3Protocol.TryGetInt64(root, "expiresAt", out expiresAt))
                    return Results.BadRequest(new { error = "invalid_grant" });
            }

            var now = clock.GetUtcNow().ToUnixTimeSeconds();
            if (expiresAt <= now || expiresAt > now + LinkV3Protocol.MaximumInviteLifetimeSeconds)
                return Results.BadRequest(new { error = "invalid_expiry" });

            await gates.RegistrationGate.WaitAsync(http.RequestAborted);
            try
            {
                // Prune expired invites for this scope before enforcing the cap.
                await db.ScopeInvites
                    .Where(x => x.ScopeId == scopeId && (x.ExpiresAt <= now || x.Used))
                    .ExecuteDeleteAsync(http.RequestAborted);

                if (await db.ScopeInvites.AnyAsync(x => x.ScopeId == scopeId && x.Id == inviteId, http.RequestAborted))
                    return Results.Conflict(new { error = "invite_exists" });

                if (await db.ScopeInvites.CountAsync(x => x.ScopeId == scopeId, http.RequestAborted) >= LinkV3Protocol.MaximumInvitesPerScope)
                    return Results.Conflict(new { error = "invite_limit_reached" });

                db.ScopeInvites.Add(new ScopeInvite
                {
                    Id = inviteId,
                    ScopeId = scopeId,
                    Kind = kind,
                    ExpiresAt = expiresAt,
                    Used = false,
                    CreatedAt = now
                });
                await db.SaveChangesAsync(http.RequestAborted);
                return Results.Ok(new { inviteId, scopeId, expiresAt });
            }
            finally
            {
                gates.RegistrationGate.Release();
            }
        }).RequireRateLimiting("device");

        // Enroll a box or browser into a scope using a single-use invite (two-step cert chain).
        app.MapPost("/api/v3/scopes/{scopeId}/nodes/join", async (string scopeId, JoinNodeRequest request, HttpContext http,
            ConnectDbContext db, AuthGates gates, ScopeSignalBroker broker, IOptions<ConnectOptions> options, TimeProvider clock) =>
        {
            if (!SecurityPolicy.HostCaller(http.Request, options.Value))
                return Results.Json(new { error = "invalid_origin" }, statusCode: 403);
            if (!LinkV3Protocol.IsHex32(scopeId)
                || !LinkV3Protocol.IsHex32(request.InviteId)
                || !LinkV3Protocol.IsHex32(request.NodeId)
                || !LinkV3Protocol.IsHex64(request.NodeToken)
                || !LinkV3Protocol.IsNodeKind(request.Kind)
                || !LinkV3Protocol.IsOpaqueCiphertext(request.Record, LinkV3Protocol.MaximumRecordLength))
                return Results.BadRequest(new { error = "invalid_join_request" });

            var origin = options.Value.PublicOrigin;
            var nodePub = LinkV3Protocol.DecodeP256PublicKey(request.NodePub);
            var grantBytes = LinkV3Protocol.DecodeB64Url(request.Grant, LinkV3Protocol.MaximumPayloadLength);
            var grantSig = LinkV3Protocol.DecodeP256Signature(request.GrantSig);
            var joinBytes = LinkV3Protocol.DecodeB64Url(request.JoinProof, LinkV3Protocol.MaximumPayloadLength);
            var joinSig = LinkV3Protocol.DecodeP256Signature(request.JoinSig);
            if (nodePub is null || grantBytes is null || grantSig is null || joinBytes is null || joinSig is null)
                return Results.BadRequest(new { error = "invalid_join_request" });

            var expectedNodeId = LinkV3Protocol.ComputeNodeId(origin, scopeId, nodePub);
            if (!string.Equals(expectedNodeId, request.NodeId, StringComparison.Ordinal))
                return Results.BadRequest(new { error = "node_id_mismatch" });

            var scope = await db.Scopes.AsNoTracking().SingleOrDefaultAsync(x => x.Id == scopeId, http.RequestAborted);
            if (scope is null) return Results.NotFound(new { error = "scope_not_found" });

            var scopePub = LinkV3Protocol.DecodeP256PublicKey(scope.AdminPublicKey);
            if (scopePub is null || !LinkV3Protocol.VerifyDomainSignature(scopePub, "tlbx-link/v3/invite|", grantBytes, grantSig))
                return Results.Json(new { error = "invalid_grant_signature" }, statusCode: 401);

            byte[]? invitePub;
            string grantKind;
            long grantExpiresAt;
            if (!LinkV3Protocol.TryParseJsonObject(grantBytes, out var grantDoc) || grantDoc is null)
                return Results.BadRequest(new { error = "invalid_grant" });
            using (grantDoc)
            {
                var root = grantDoc.RootElement;
                if (!LinkV3Protocol.TryGetInt64(root, "v", out var version) || version != 3
                    || !LinkV3Protocol.TryGetString(root, "origin", out var grantOrigin) || !string.Equals(grantOrigin, origin, StringComparison.Ordinal)
                    || !LinkV3Protocol.TryGetString(root, "scopeId", out var grantScopeId) || !string.Equals(grantScopeId, scopeId, StringComparison.Ordinal)
                    || !LinkV3Protocol.TryGetString(root, "inviteId", out var grantInviteId) || !string.Equals(grantInviteId, request.InviteId, StringComparison.Ordinal)
                    || !LinkV3Protocol.TryGetString(root, "invitePub", out var invitePubStr)
                    || !LinkV3Protocol.TryGetString(root, "kind", out grantKind) || !LinkV3Protocol.IsInviteKind(grantKind)
                    || !LinkV3Protocol.TryGetInt64(root, "expiresAt", out grantExpiresAt))
                    return Results.BadRequest(new { error = "invalid_grant" });
                invitePub = LinkV3Protocol.DecodeP256PublicKey(invitePubStr);
                if (invitePub is null) return Results.BadRequest(new { error = "invalid_grant" });
            }

            if (grantKind != "any" && !string.Equals(grantKind, request.Kind, StringComparison.Ordinal))
                return Results.Json(new { error = "invite_kind_mismatch" }, statusCode: 403);

            var now = clock.GetUtcNow().ToUnixTimeSeconds();
            if (grantExpiresAt <= now)
                return Results.Json(new { error = "invite_expired" }, statusCode: 410);

            long? nodeExpiresAt = null;
            if (request.ExpiresAt is long reqExp)
            {
                if (request.Kind != "browser" || reqExp <= now + 60 || reqExp > now + 24 * 3600)
                    return Results.BadRequest(new { error = "invalid_session_expiry" });
                nodeExpiresAt = reqExp;
            }

            if (!LinkV3Protocol.VerifyDomainSignature(invitePub, "tlbx-link/v3/join|", joinBytes, joinSig))
                return Results.Json(new { error = "invalid_join_signature" }, statusCode: 401);

            if (!LinkV3Protocol.TryParseJsonObject(joinBytes, out var joinDoc) || joinDoc is null)
                return Results.BadRequest(new { error = "invalid_join_proof" });
            using (joinDoc)
            {
                var root = joinDoc.RootElement;
                if (!LinkV3Protocol.TryGetInt64(root, "v", out var version) || version != 3
                    || !LinkV3Protocol.TryGetString(root, "origin", out var joinOrigin) || !string.Equals(joinOrigin, origin, StringComparison.Ordinal)
                    || !LinkV3Protocol.TryGetString(root, "scopeId", out var joinScopeId) || !string.Equals(joinScopeId, scopeId, StringComparison.Ordinal)
                    || !LinkV3Protocol.TryGetString(root, "inviteId", out var joinInviteId) || !string.Equals(joinInviteId, request.InviteId, StringComparison.Ordinal)
                    || !LinkV3Protocol.TryGetString(root, "nodeId", out var joinNodeId) || !string.Equals(joinNodeId, expectedNodeId, StringComparison.Ordinal)
                    || !LinkV3Protocol.TryGetString(root, "nodePub", out var joinNodePub) || !string.Equals(joinNodePub, request.NodePub, StringComparison.Ordinal)
                    || !LinkV3Protocol.TryGetString(root, "kind", out var joinKind) || !string.Equals(joinKind, request.Kind, StringComparison.Ordinal))
                    return Results.BadRequest(new { error = "invalid_join_proof" });
            }

            var tokenHash = SecurityPolicy.Hash(request.NodeToken!);
            ScopeNode createdNode;

            await gates.RegistrationGate.WaitAsync(http.RequestAborted);
            try
            {
                var invite = await db.ScopeInvites.SingleOrDefaultAsync(x => x.ScopeId == scopeId && x.Id == request.InviteId, http.RequestAborted);
                if (invite is null || invite.Used || invite.ExpiresAt <= now)
                    return Results.Json(new { error = "invite_unavailable" }, statusCode: 410);

                if (await db.ScopeNodes.AnyAsync(x => x.ScopeId == scopeId && x.Id == expectedNodeId, http.RequestAborted))
                    return Results.Conflict(new { error = "node_already_enrolled" });

                if (await db.ScopeNodes.AnyAsync(x => x.TokenHash == tokenHash, http.RequestAborted))
                    return Results.BadRequest(new { error = "invalid_join_request" });

                if (await db.ScopeNodes.CountAsync(x => x.ScopeId == scopeId, http.RequestAborted) >= LinkV3Protocol.MaximumNodesPerScope)
                    return Results.Conflict(new { error = "scope_node_limit" });

                await using var tx = await db.Database.BeginTransactionAsync(http.RequestAborted);
                invite.Used = true;
                createdNode = new ScopeNode
                {
                    Id = expectedNodeId,
                    ScopeId = scopeId,
                    Kind = request.Kind!,
                    PublicKey = request.NodePub!,
                    TokenHash = tokenHash,
                    Record = request.Record!,
                    Grant = request.Grant!,
                    GrantSignature = request.GrantSig!,
                    JoinProof = request.JoinProof!,
                    JoinSignature = request.JoinSig!,
                    CreatedAt = now,
                    ExpiresAt = nodeExpiresAt
                };
                db.ScopeNodes.Add(createdNode);
                await db.SaveChangesAsync(http.RequestAborted);
                await tx.CommitAsync(http.RequestAborted);
            }
            finally
            {
                gates.RegistrationGate.Release();
            }

            await broker.BroadcastNodeJoinedAsync(createdNode);
            return Results.Ok(new
            {
                enrolled = true,
                scopeId,
                nodeId = expectedNodeId,
                scopeRecord = scope.Record,
                epoch = scope.Epoch
            });
        }).RequireRateLimiting("device");

        // Publish a signed revocation state epoch. Immediately disconnects revoked nodes and broadcasts to peers.
        app.MapPost("/api/v3/scopes/{scopeId}/revocations", async (string scopeId, PublishRevocationRequest request, HttpContext http,
            ConnectDbContext db, AuthGates gates, ScopeSignalBroker broker, IOptions<ConnectOptions> options) =>
        {
            if (!SecurityPolicy.HostCaller(http.Request, options.Value))
                return Results.Json(new { error = "invalid_origin" }, statusCode: 403);
            if (!LinkV3Protocol.IsHex32(scopeId))
                return Results.BadRequest(new { error = "invalid_scope_id" });

            var origin = options.Value.PublicOrigin;
            var stateBytes = LinkV3Protocol.DecodeB64Url(request.State, 64 * 1024);
            var sig = LinkV3Protocol.DecodeP256Signature(request.Sig);
            if (stateBytes is null || sig is null)
                return Results.BadRequest(new { error = "invalid_revocation" });

            long epoch;
            var revokedIds = new List<string>();
            if (!LinkV3Protocol.TryParseJsonObject(stateBytes, out var doc) || doc is null)
                return Results.BadRequest(new { error = "invalid_revocation" });
            using (doc)
            {
                var root = doc.RootElement;
                if (!LinkV3Protocol.TryGetInt64(root, "v", out var version) || version != 3
                    || !LinkV3Protocol.TryGetString(root, "origin", out var stateOrigin) || !string.Equals(stateOrigin, origin, StringComparison.Ordinal)
                    || !LinkV3Protocol.TryGetString(root, "scopeId", out var stateScopeId) || !string.Equals(stateScopeId, scopeId, StringComparison.Ordinal)
                    || !LinkV3Protocol.TryGetInt64(root, "epoch", out epoch) || epoch < 1
                    || !root.TryGetProperty("revokedNodeIds", out var arr) || arr.ValueKind != JsonValueKind.Array)
                    return Results.BadRequest(new { error = "invalid_revocation" });

                foreach (var item in arr.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.String || !LinkV3Protocol.IsHex32(item.GetString()) || revokedIds.Count >= LinkV3Protocol.MaximumRevokedNodeIds)
                        return Results.BadRequest(new { error = "invalid_revocation" });
                    revokedIds.Add(item.GetString()!);
                }
            }

            await gates.RegistrationGate.WaitAsync(http.RequestAborted);
            try
            {
                var scope = await db.Scopes.SingleOrDefaultAsync(x => x.Id == scopeId, http.RequestAborted);
                if (scope is null) return Results.NotFound(new { error = "scope_not_found" });

                var scopePub = LinkV3Protocol.DecodeP256PublicKey(scope.AdminPublicKey);
                if (scopePub is null || !LinkV3Protocol.VerifyDomainSignature(scopePub, "tlbx-link/v3/revocation|", stateBytes, sig))
                    return Results.Json(new { error = "invalid_signature" }, statusCode: 401);

                if (epoch <= scope.Epoch)
                    return Results.Conflict(new { error = "stale_epoch", currentEpoch = scope.Epoch });

                await using var tx = await db.Database.BeginTransactionAsync(http.RequestAborted);
                scope.Epoch = epoch;
                scope.RevocationState = request.State!;
                scope.RevocationSignature = request.Sig!;
                if (revokedIds.Count > 0)
                {
                    await db.ScopeNodes
                        .Where(x => x.ScopeId == scopeId && revokedIds.Contains(x.Id))
                        .ExecuteDeleteAsync(http.RequestAborted);
                }
                await db.SaveChangesAsync(http.RequestAborted);
                await tx.CommitAsync(http.RequestAborted);
            }
            finally
            {
                gates.RegistrationGate.Release();
            }

            await broker.ApplyRevocationAsync(scopeId, revokedIds, epoch, request.State!, request.Sig!);
            return Results.Ok(new { scopeId, epoch, revokedCount = revokedIds.Count });
        }).RequireRateLimiting("device");

        // Self-revoke: a node removes itself from its scope using its bearer token.
        app.MapPost("/api/v3/scopes/{scopeId}/nodes/self-revoke", async (string scopeId, HttpContext http,
            ConnectDbContext db, ScopeSignalBroker broker, IOptions<ConnectOptions> options) =>
        {
            if (!SecurityPolicy.HostCaller(http.Request, options.Value))
                return Results.Json(new { error = "invalid_origin" }, statusCode: 403);
            if (!LinkV3Protocol.IsHex32(scopeId))
                return Results.BadRequest(new { error = "invalid_scope_id" });

            var token = SecurityPolicy.BearerToken(http.Request);
            if (token is null) return Results.Unauthorized();
            var hash = SecurityPolicy.Hash(token);

            var node = await db.ScopeNodes.AsNoTracking()
                .SingleOrDefaultAsync(x => x.ScopeId == scopeId && x.TokenHash == hash, http.RequestAborted);
            if (node is null) return Results.Unauthorized();

            await db.ScopeNodes.Where(x => x.ScopeId == scopeId && x.Id == node.Id && x.TokenHash == hash)
                .ExecuteDeleteAsync(http.RequestAborted);
            await broker.DisconnectNodeAsync(scopeId, node.Id);
            await broker.BroadcastNodeRemovedAsync(scopeId, node.Id);
            return Results.NoContent();
        }).RequireRateLimiting("device");

        // Zero-knowledge ephemeral pairing rendezvous (compact QR / 8-char code).
        app.MapPost("/api/v3/pairing", (CreatePairingRequest request, HttpContext http, PairingBroker pairing,
            IOptions<ConnectOptions> options, TimeProvider clock) =>
        {
            if (!SecurityPolicy.HostCaller(http.Request, options.Value))
                return Results.Json(new { error = "invalid_origin" }, statusCode: 403);
            var res = pairing.CreateSession(request.WaiterPub ?? "", request.Mode ?? "device", request.DeviceHint, clock.GetUtcNow());
            if (!res.Success)
                return Results.Json(new { error = res.Error }, statusCode: res.Error == "pairing_capacity_reached" ? 503 : 400);
            return Results.Ok(new { code = res.Code, pollSecret = res.PollSecret, expiresAt = res.ExpiresAt });
        }).RequireRateLimiting("pairing");

        app.MapGet("/api/v3/pairing/{code}", (string code, HttpContext http, PairingBroker pairing,
            IOptions<ConnectOptions> options, TimeProvider clock) =>
        {
            if (!SecurityPolicy.HostCaller(http.Request, options.Value))
                return Results.Json(new { error = "invalid_origin" }, statusCode: 403);
            var lookup = pairing.GetForApprover(code, clock.GetUtcNow());
            if (lookup is null)
                return Results.Json(new { error = "pairing_not_found" }, statusCode: 404);
            return Results.Ok(lookup);
        }).RequireRateLimiting("pairing");

        app.MapPost("/api/v3/pairing/{code}/approve", (string code, ApprovePairingRequest request, HttpContext http,
            PairingBroker pairing, IOptions<ConnectOptions> options, TimeProvider clock) =>
        {
            if (!SecurityPolicy.HostCaller(http.Request, options.Value))
                return Results.Json(new { error = "invalid_origin" }, statusCode: 403);
            var res = pairing.Approve(code, request.ApproverPub ?? "", request.Ciphertext ?? "", clock.GetUtcNow());
            return res.Success
                ? Results.Ok(new { approved = true })
                : Results.Json(new { error = res.Error }, statusCode: res.StatusCode);
        }).RequireRateLimiting("pairing");

        app.MapPost("/api/v3/pairing/{code}/reject", (string code, HttpContext http,
            PairingBroker pairing, IOptions<ConnectOptions> options, TimeProvider clock) =>
        {
            if (!SecurityPolicy.HostCaller(http.Request, options.Value))
                return Results.Json(new { error = "invalid_origin" }, statusCode: 403);
            var res = pairing.Reject(code, clock.GetUtcNow());
            return res.Success
                ? Results.Ok(new { rejected = true })
                : Results.Json(new { error = res.Error }, statusCode: res.StatusCode);
        }).RequireRateLimiting("pairing");

        app.MapPost("/api/v3/pairing/{code}/poll", (string code, PollPairingRequest request, HttpContext http,
            PairingBroker pairing, IOptions<ConnectOptions> options, TimeProvider clock) =>
        {
            if (!SecurityPolicy.HostCaller(http.Request, options.Value))
                return Results.Json(new { error = "invalid_origin" }, statusCode: 403);
            var res = pairing.Poll(code, request.PollSecret, clock.GetUtcNow());
            return res.StatusCode == 200
                ? Results.Ok(new { status = res.Status, approverPub = res.ApproverPub, ciphertext = res.Ciphertext, expiresAt = res.ExpiresAt })
                : Results.Json(new { error = res.Status }, statusCode: res.StatusCode);
        }).RequireRateLimiting("device");

        // Zero-knowledge Key Courier (Schlüssel-Wasserträger): single-use encrypted dropbox for phone handoff.
        app.MapPost("/api/v3/pairing/courier", (CreateCourierRequest request, HttpContext http,
            PairingBroker pairing, IOptions<ConnectOptions> options, TimeProvider clock) =>
        {
            if (!SecurityPolicy.HostCaller(http.Request, options.Value))
                return Results.Json(new { error = "invalid_origin" }, statusCode: 403);
            var res = pairing.CreateCourier(request.Ciphertext ?? "", clock.GetUtcNow());
            if (!res.Success)
                return Results.Json(new { error = res.Error }, statusCode: res.Error == "pairing_capacity_reached" ? 503 : 400);
            return Results.Ok(new { code = res.Code, expiresAt = res.ExpiresAt });
        }).RequireRateLimiting("pairing");

        app.MapPost("/api/v3/pairing/courier/{code}/pickup", (string code, HttpContext http,
            PairingBroker pairing, IOptions<ConnectOptions> options, TimeProvider clock) =>
        {
            if (!SecurityPolicy.HostCaller(http.Request, options.Value))
                return Results.Json(new { error = "invalid_origin" }, statusCode: 403);
            var res = pairing.PickupCourier(code, clock.GetUtcNow());
            return res.StatusCode == 200
                ? Results.Ok(new { ciphertext = res.Ciphertext })
                : Results.Json(new { error = res.Error }, statusCode: res.StatusCode);
        }).RequireRateLimiting("pairing");

        // Optional Zero-Knowledge Encrypted Vault (Passkey-PRF backed). Server sees only opaque AES-GCM ciphertext.
        app.MapPut("/api/v3/vault/{vaultId}", async (string vaultId, UpsertVaultRequest request, HttpContext http,
            ConnectDbContext db, AuthGates gates, IOptions<ConnectOptions> options, TimeProvider clock) =>
        {
            if (!SecurityPolicy.HostCaller(http.Request, options.Value))
                return Results.Json(new { error = "invalid_origin" }, statusCode: 403);
            var origin = options.Value.PublicOrigin;
            var authPub = LinkV3Protocol.DecodeP256PublicKey(request.AuthPub);
            var proofBytes = LinkV3Protocol.DecodeB64Url(request.Proof, LinkV3Protocol.MaximumPayloadLength);
            var sig = LinkV3Protocol.DecodeP256Signature(request.Sig);
            if (!LinkV3Protocol.IsHex32(vaultId) || authPub is null || proofBytes is null || sig is null
                || !LinkV3Protocol.IsOpaqueCiphertext(request.Ciphertext, 32768))
                return Results.BadRequest(new { error = "invalid_vault_request" });
            if (!LinkV3Protocol.VerifyDomainSignature(authPub, "tlbx-link/v3/vault-put|", proofBytes, sig))
                return Results.Json(new { error = "invalid_signature" }, statusCode: 401);
            if (!LinkV3Protocol.TryParseJsonObject(proofBytes, out var doc) || doc is null)
                return Results.BadRequest(new { error = "invalid_vault_proof" });
            using (doc)
            {
                var root = doc.RootElement;
                if (!LinkV3Protocol.TryGetInt64(root, "v", out var version) || version != 3
                    || !LinkV3Protocol.TryGetString(root, "origin", out var pOrigin) || !string.Equals(pOrigin, origin, StringComparison.Ordinal)
                    || !LinkV3Protocol.TryGetString(root, "vaultId", out var pVaultId) || !string.Equals(pVaultId, vaultId, StringComparison.Ordinal)
                    || !LinkV3Protocol.TryGetInt64(root, "issuedAt", out var issuedAt))
                    return Results.BadRequest(new { error = "invalid_vault_proof" });
                var now = clock.GetUtcNow().ToUnixTimeSeconds();
                if (Math.Abs(now - issuedAt) > 300)
                    return Results.BadRequest(new { error = "stale_vault_proof" });
            }

            await gates.RegistrationGate.WaitAsync(http.RequestAborted);
            try
            {
                var existing = await db.Vaults.SingleOrDefaultAsync(x => x.Id == vaultId, http.RequestAborted);
                var now = clock.GetUtcNow().ToUnixTimeSeconds();
                if (existing is not null)
                {
                    if (!string.Equals(existing.AuthPublicKey, request.AuthPub, StringComparison.Ordinal))
                        return Results.Json(new { error = "vault_auth_mismatch" }, statusCode: 403);
                    existing.Ciphertext = request.Ciphertext!;
                    existing.UpdatedAt = now;
                }
                else
                {
                    db.Vaults.Add(new LinkVault
                    {
                        Id = vaultId,
                        AuthPublicKey = request.AuthPub!,
                        Ciphertext = request.Ciphertext!,
                        UpdatedAt = now
                    });
                }
                await db.SaveChangesAsync(http.RequestAborted);
                return Results.Ok(new { vaultId, updatedAt = now });
            }
            finally
            {
                gates.RegistrationGate.Release();
            }
        }).RequireRateLimiting("device");

        app.MapGet("/api/v3/vault/{vaultId}", async (string vaultId, HttpContext http, ConnectDbContext db, IOptions<ConnectOptions> options) =>
        {
            if (!SecurityPolicy.HostCaller(http.Request, options.Value))
                return Results.Json(new { error = "invalid_origin" }, statusCode: 403);
            if (!LinkV3Protocol.IsHex32(vaultId))
                return Results.BadRequest(new { error = "invalid_vault_id" });
            var existing = await db.Vaults.AsNoTracking().SingleOrDefaultAsync(x => x.Id == vaultId, http.RequestAborted);
            if (existing is null)
                return Results.NotFound(new { error = "vault_not_found" });
            return Results.Ok(new { vaultId = existing.Id, ciphertext = existing.Ciphertext, updatedAt = existing.UpdatedAt });
        }).RequireRateLimiting("device");

        app.MapDelete("/api/v3/vault/{vaultId}", async (string vaultId, [Microsoft.AspNetCore.Mvc.FromBody] DeleteVaultRequest request, HttpContext http,
            ConnectDbContext db, AuthGates gates, IOptions<ConnectOptions> options, TimeProvider clock) =>
        {
            if (!SecurityPolicy.HostCaller(http.Request, options.Value))
                return Results.Json(new { error = "invalid_origin" }, statusCode: 403);
            var origin = options.Value.PublicOrigin;
            var proofBytes = LinkV3Protocol.DecodeB64Url(request.Proof, LinkV3Protocol.MaximumPayloadLength);
            var sig = LinkV3Protocol.DecodeP256Signature(request.Sig);
            if (!LinkV3Protocol.IsHex32(vaultId) || proofBytes is null || sig is null)
                return Results.BadRequest(new { error = "invalid_vault_request" });

            await gates.RegistrationGate.WaitAsync(http.RequestAborted);
            try
            {
                var existing = await db.Vaults.SingleOrDefaultAsync(x => x.Id == vaultId, http.RequestAborted);
                if (existing is null) return Results.NotFound(new { error = "vault_not_found" });
                var authPub = LinkV3Protocol.DecodeP256PublicKey(existing.AuthPublicKey);
                if (authPub is null || !LinkV3Protocol.VerifyDomainSignature(authPub, "tlbx-link/v3/vault-delete|", proofBytes, sig))
                    return Results.Json(new { error = "invalid_signature" }, statusCode: 401);
                if (!LinkV3Protocol.TryParseJsonObject(proofBytes, out var doc) || doc is null)
                    return Results.BadRequest(new { error = "invalid_vault_proof" });
                using (doc)
                {
                    var root = doc.RootElement;
                    if (!LinkV3Protocol.TryGetInt64(root, "v", out var version) || version != 3
                        || !LinkV3Protocol.TryGetString(root, "origin", out var pOrigin) || !string.Equals(pOrigin, origin, StringComparison.Ordinal)
                        || !LinkV3Protocol.TryGetString(root, "vaultId", out var pVaultId) || !string.Equals(pVaultId, vaultId, StringComparison.Ordinal)
                        || !LinkV3Protocol.TryGetInt64(root, "issuedAt", out var issuedAt))
                        return Results.BadRequest(new { error = "invalid_vault_proof" });
                    if (Math.Abs(clock.GetUtcNow().ToUnixTimeSeconds() - issuedAt) > 300)
                        return Results.BadRequest(new { error = "stale_vault_proof" });
                }
                db.Vaults.Remove(existing);
                await db.SaveChangesAsync(http.RequestAborted);
                return Results.NoContent();
            }
            finally
            {
                gates.RegistrationGate.Release();
            }
        }).RequireRateLimiting("device");

        // Unified Link v3 node signaling & live presence WebSocket (boxes and browsers).
        app.MapMethods("/ws/v3/node", ["GET", "CONNECT"], (HttpContext http, ScopeSignalBroker broker, IOptions<ConnectOptions> options) =>
        {
            if (http.Request.Headers.ContainsKey("Origin") && !SecurityPolicy.SameOrigin(http.Request, options.Value))
            {
                http.Response.StatusCode = 403;
                return Task.CompletedTask;
            }
            return broker.RunNodeAsync(http);
        }).RequireRateLimiting("ws");
    }

    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    public sealed record CreateScopeRequest(string? ScopeId, string? ScopePub, string? Record, string? CreateProof, string? CreateSig);

    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    public sealed record CreateInviteRequest(string? Grant, string? GrantSig);

    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    public sealed record JoinNodeRequest(
        string? InviteId,
        string? NodeId,
        string? NodePub,
        string? NodeToken,
        string? Kind,
        string? Record,
        string? Grant,
        string? GrantSig,
        string? JoinProof,
        string? JoinSig,
        long? ExpiresAt = null);

    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    public sealed record PublishRevocationRequest(string? State, string? Sig);

    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    public sealed record CreatePairingRequest(string? WaiterPub, string? Mode, string? DeviceHint);

    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    public sealed record ApprovePairingRequest(string? ApproverPub, string? Ciphertext);

    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    public sealed record PollPairingRequest(string? PollSecret);

    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    public sealed record CreateCourierRequest(string? Ciphertext);

    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    public sealed record UpsertVaultRequest(string? AuthPub, string? Ciphertext, string? Proof, string? Sig);

    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    public sealed record DeleteVaultRequest(string? Proof, string? Sig);
}
