using Connect.Server.Data;
using Connect.Server.Signaling;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using System.Text.Json.Serialization;

namespace Connect.Server.Security;

public static class AccountEndpoints
{
    public const string LoginSessionProperty = "tlbx.login-session";
    public const string KeyDeviceProperty = "tlbx.key-device";

    public static void MapAccountEndpoints(this WebApplication app)
    {
        app.MapGet("/api/account/me", async (HttpContext http, IAntiforgery csrf, UserManager<ConnectUser> users, IOptions<ConnectOptions> options) =>
        {
            var user = await users.GetUserAsync(http.User);
            var ticket = await http.AuthenticateAsync(IdentityConstants.ApplicationScheme);
            var keyDevice = ticket.Properties?.Items.TryGetValue(KeyDeviceProperty, out var id) == true ? id : null;
            return Results.Ok(AccountState(http, user, keyDevice, options.Value));
        });
        app.MapPost("/api/account/logout", async (HttpContext http, SignInManager<ConnectUser> signIn,
            UserManager<ConnectUser> users, ConnectDbContext db, SignalBroker broker, AuthGates gates) =>
        {
            await gates.SessionGate.WaitAsync();
            try
            {
                var current = await KeySessions.ReadAsync(http);
                if (current is null || !await KeySessions.IsLiveAsync(db, current)) return Results.Unauthorized();
                var members = await KeySessions.MembersAsync(db, current.FamilyId);
                if (!await KeySessions.RevokeAsync(db, users, current, members, null, CookieLifetime(http)))
                    return Results.Problem("The browser family could not be revoked.", statusCode: 503);
                await broker.DisconnectFamilyAsync(current.FamilyId, null, members);
                await signIn.SignOutAsync();
                return Results.NoContent();
            }
            finally { gates.SessionGate.Release(); }
        }).RequireAuthorization().BrowserMutation();
        app.MapPost("/api/account/logout-device", async (LogoutDeviceRequest request, HttpContext http,
            SignInManager<ConnectUser> signIn, UserManager<ConnectUser> users, ConnectDbContext db,
            SignalBroker broker, AuthGates gates) =>
        {
            if (!LinkProtocol.IsDeviceId(request.DeviceId)) return Results.BadRequest(new { error = "invalid_device" });
            await gates.SessionGate.WaitAsync();
            try
            {
                var current = await KeySessions.ReadAsync(http);
                if (current is null || !await KeySessions.IsLiveAsync(db, current)) return Results.Unauthorized();
                var members = await KeySessions.MembersAsync(db, current.FamilyId);
                if (!members.Any(x => x.Value![13..] == request.DeviceId))
                    return await KeySessions.DeviceWasRevokedAsync(db, current.FamilyId, request.DeviceId!)
                        ? Results.NoContent() : Results.NotFound(new { error = "device_not_in_family" });
                if (!await KeySessions.RevokeAsync(db, users, current, members, request.DeviceId, CookieLifetime(http)))
                    return Results.Problem("The device sessions could not be revoked.", statusCode: 503);
                await broker.DisconnectFamilyAsync(current.FamilyId, request.DeviceId, members);
                if (current.DeviceId == request.DeviceId) await signIn.SignOutAsync();
                return Results.NoContent();
            }
            finally { gates.SessionGate.Release(); }
        }).RequireAuthorization().BrowserMutation();
    }

    internal static object AccountState(HttpContext http, ConnectUser? user, string? deviceId, ConnectOptions options)
    {
        var origins = options.ResolveOrigins(http.Request.Host)!;
        return new
        {
            authenticated = user is not null, id = user?.Id,
            deviceId = user is null ? null : deviceId,
            linkSlug = user is null || deviceId is null ? null : options.DeviceLinks.GetValueOrDefault(deviceId),
            csrfToken = http.RequestServices.GetRequiredService<IAntiforgery>().GetAndStoreTokens(http).RequestToken,
            workspaceOrigin = origins.WorkspaceOrigin, previewOrigin = origins.PreviewOrigin
        };
    }

    internal static AuthenticationProperties CreateKeyLoginProperties(string deviceId, string familyId, TimeSpan lifetime)
    {
        var now = DateTimeOffset.UtcNow;
        var properties = new AuthenticationProperties { IsPersistent = false, AllowRefresh = false, IssuedUtc = now, ExpiresUtc = now + lifetime };
        properties.Items[LoginSessionProperty] = Guid.NewGuid().ToString("N");
        properties.Items[KeyDeviceProperty] = deviceId;
        properties.Items[KeySessions.FamilyProperty] = familyId;
        return properties;
    }

    internal static TimeSpan CookieLifetime(HttpContext http) => http.RequestServices
        .GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>().Get(IdentityConstants.ApplicationScheme).ExpireTimeSpan;

    internal static async Task<(string Id, string FamilyId, DateTimeOffset ExpiresAt)?> GetLoginSessionAsync(HttpContext http)
    {
        var session = await KeySessions.ReadAsync(http);
        var db = http.RequestServices.GetRequiredService<ConnectDbContext>();
        return session is not null && await KeySessions.IsLiveAsync(db, session) ? (session.Id, session.FamilyId, session.ExpiresAt) : null;
    }

    public static async Task ValidateLoginSessionAsync(CookieValidatePrincipalContext context)
    {
        var membership = KeySessions.FromTicket(context.Principal, context.Properties);
        if (membership is null)
        {
            context.RejectPrincipal();
            await context.HttpContext.SignOutAsync(IdentityConstants.ApplicationScheme);
            return;
        }
        // Keep Identity's standard security-stamp validation/principal refresh in the chain.
        await SecurityStampValidator.ValidatePrincipalAsync(context);
        // Membership has a fixed finite lifetime; Identity principal refresh must not renew the ticket.
        context.ShouldRenew = false;
        if (context.Principal?.Identity?.IsAuthenticated != true
            || !context.Properties.Items.TryGetValue(LoginSessionProperty, out var session)
            || !Guid.TryParseExact(session, "N", out _)) return;
        var users = context.HttpContext.RequestServices.GetRequiredService<UserManager<ConnectUser>>();
        var user = await users.GetUserAsync(context.Principal);
        var db = context.HttpContext.RequestServices.GetRequiredService<ConnectDbContext>();
        if (user is null || !await db.Devices.AnyAsync(x => x.Id == membership.DeviceId && x.OwnerId == user.Id)
            || !await KeySessions.IsLiveAsync(db, membership))
        { context.RejectPrincipal(); return; }
    }

    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    public sealed record LogoutDeviceRequest(string? DeviceId);

}
