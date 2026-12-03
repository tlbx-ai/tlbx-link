using System.Text.Json.Serialization;
using Connect.Server.Data;
using Connect.Server.Signaling;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Connect.Server.Security;

public static class KeyEndpoints
{
    public static void MapKeyEndpoints(this WebApplication app)
    {
        app.MapPost("/api/keys/revoke", async (HttpContext http, ConnectDbContext db, SignalBroker broker, IOptions<ConnectOptions> options) =>
        {
            if (!SecurityPolicy.HostCaller(http.Request, options.Value)) return Results.Json(new { error = "invalid_origin" }, statusCode: 403);
            var token = SecurityPolicy.BearerToken(http.Request);
            if (token is null) return Results.Unauthorized();
            var hash = SecurityPolicy.Hash(token);
            var device = await db.Devices.AsNoTracking().SingleOrDefaultAsync(x => x.TokenHash == hash);
            if (device is null || await db.Devices.Where(x => x.Id == device.Id && x.TokenHash == hash).ExecuteDeleteAsync() != 1)
                return Results.Unauthorized();
            await broker.DisconnectDeviceAsync(device.Id);
            return Results.NoContent();
        }).RequireRateLimiting("device");

        // A computer registers itself during local setup. The vault token proves possession of the Link key.
        app.MapPost("/api/v2/devices", async (RegisterRequest request, HttpContext http, ConnectDbContext db,
            UserManager<ConnectUser> users, AuthGates gates, SignalBroker broker, IOptions<ConnectOptions> options) =>
        {
            if (!SecurityPolicy.HostCaller(http.Request, options.Value)) return Results.Json(new { error = "invalid_origin" }, statusCode: 403);
            var vault = LinkProtocol.VaultHash(request.VaultToken);
            if (vault is null || !LinkProtocol.IsDeviceId(request.DeviceId) || !LinkProtocol.IsHostToken(request.HostToken) || !LinkProtocol.IsRecord(request.Record))
                return Results.BadRequest(new { error = "invalid_registration" });
            var tokenHash = SecurityPolicy.Hash(request.HostToken!);
            await gates.RegistrationGate.WaitAsync();
            try
            {
                var existing = await db.Devices.SingleOrDefaultAsync(x => x.Id == request.DeviceId);
                if (existing is not null)
                {
                    if (existing.VaultHash != vault) return Results.Conflict(new { error = "registration_conflict" });
                    if (await db.Devices.AnyAsync(x => x.TokenHash == tokenHash && x.Id != existing.Id))
                        return Results.BadRequest(new { error = "invalid_registration" });
                    var tokenChanged = existing.TokenHash != tokenHash;
                    existing.TokenHash = tokenHash;
                    existing.Record = request.Record!;
                    await db.SaveChangesAsync();
                    if (tokenChanged) await broker.DisconnectDeviceAsync(existing.Id);
                    return Results.Ok(new { registered = true, deviceId = existing.Id });
                }
                if (await db.Devices.CountAsync(x => x.VaultHash == vault) >= LinkProtocol.MaximumDevicesPerVault)
                    return Results.Json(new { error = "vault_device_limit" }, statusCode: 409);
                if (await db.Devices.AnyAsync(x => x.TokenHash == tokenHash))
                    return Results.BadRequest(new { error = "invalid_registration" });
                await using var transaction = await db.Database.BeginTransactionAsync();
                var user = new ConnectUser();
                user.UserName = user.Id;
                if (!(await users.CreateAsync(user)).Succeeded) return Results.Problem(statusCode: 503);
                db.Devices.Add(new Device
                {
                    Id = request.DeviceId!, OwnerId = user.Id, VaultHash = vault, TokenHash = tokenHash,
                    Record = request.Record!, CreatedAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
                });
                await db.SaveChangesAsync();
                await transaction.CommitAsync();
                return Results.Ok(new { registered = true, deviceId = request.DeviceId });
            }
            finally { gates.RegistrationGate.Release(); }
        }).RequireRateLimiting("device");

        app.MapPost("/api/keys/authenticate", async (AuthenticateRequest request, HttpContext http, ConnectDbContext db,
            AuthGates gates, UserManager<ConnectUser> users, SignInManager<ConnectUser> signIn, IOptions<ConnectOptions> options) =>
        {
            if (options.Value.PublicOriginFor(http.Request) is null || !SecurityPolicy.SameOrigin(http.Request, options.Value))
                return Results.Json(new { error = "invalid_origin" }, statusCode: 403);
            try { await http.RequestServices.GetRequiredService<IAntiforgery>().ValidateRequestAsync(http); }
            catch (AntiforgeryValidationException) { return Results.Json(new { error = "invalid_csrf" }, statusCode: 403); }
            var vault = LinkProtocol.VaultHash(request.VaultToken);
            if (vault is null || !LinkProtocol.IsDeviceId(request.DeviceId)) return Results.BadRequest(new { error = "invalid_request" });
            var device = await db.Devices.AsNoTracking().SingleOrDefaultAsync(x => x.Id == request.DeviceId && x.VaultHash == vault);
            if (device is null) return Results.Json(new { error = "device_not_found" }, statusCode: 401);
            await gates.SessionGate.WaitAsync();
            try
            {
                var current = await KeySessions.ReadAsync(http);
                if (current is not null && !await KeySessions.IsLiveAsync(db, current))
                    return Results.Json(new { error = "fresh_login_required" }, statusCode: 401);
                var family = current?.FamilyId ?? Guid.NewGuid().ToString("N");
                if (await KeySessions.FamilyRevokedAsync(db, family))
                    return Results.Json(new { error = "fresh_login_required" }, statusCode: 401);
                var user = await users.FindByIdAsync(device.OwnerId);
                if (user is null) return Results.Unauthorized();
                var properties = AccountEndpoints.CreateKeyLoginProperties(device.Id, family, AccountEndpoints.CookieLifetime(http));
                await using var transaction = await db.Database.BeginTransactionAsync();
                if (!await KeySessions.AddAsync(db, users, user, properties))
                    return Results.Json(new { error = "session_limit_or_store_unavailable" }, statusCode: 429);
                await transaction.CommitAsync();
                await signIn.SignInAsync(user, properties, "key");
                return Results.Ok(AccountEndpoints.AccountState(http, user, device.Id, options.Value));
            }
            finally { gates.SessionGate.Release(); }
        }).RequireRateLimiting("login");
    }

    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    public sealed record RegisterRequest(string? VaultToken, string? DeviceId, string? HostToken, string? Record);
    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    public sealed record AuthenticateRequest(string? DeviceId, string? VaultToken);
}
