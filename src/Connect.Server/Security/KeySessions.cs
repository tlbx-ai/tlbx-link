using System.Globalization;
using System.Security.Claims;
using Connect.Server.Data;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace Connect.Server.Security;

/// <summary>Bounded membership metadata in Identity's existing token store. Cookie tickets remain the credentials.</summary>
public static class KeySessions
{
    public const string FamilyProperty = "tlbx.key-family";
    public const string MemberProvider = "tlbx.Connect.Member";
    public const string FamilyRevocationProvider = "tlbx.Connect.FamilyLogout";
    public const string DeviceRevocationProvider = "tlbx.Connect.DeviceLogout";

    public sealed record Session(string OwnerId, string DeviceId, string FamilyId, string Id, DateTimeOffset ExpiresAt);
    public static Session? FromTicket(ClaimsPrincipal? principal, AuthenticationProperties? properties)
    {
        var owner = principal?.FindFirstValue(ClaimTypes.NameIdentifier);
        if (principal?.Identity?.IsAuthenticated != true || owner is null || properties is null
            || !properties.Items.TryGetValue(FamilyProperty, out var family) || !Guid.TryParseExact(family, "N", out _)
            || !properties.Items.TryGetValue(AccountEndpoints.LoginSessionProperty, out var sid) || !Guid.TryParseExact(sid, "N", out _)
            || !properties.Items.TryGetValue(AccountEndpoints.KeyDeviceProperty, out var device) || !LinkProtocol.IsDeviceId(device)
            || properties.ExpiresUtc is not { } expires || expires <= DateTimeOffset.UtcNow) return null;
        return new(owner, device!, family!, sid!, expires);
    }

    public static async Task<Session?> ReadAsync(HttpContext http)
    {
        var result = await http.AuthenticateAsync(IdentityConstants.ApplicationScheme);
        return result.Succeeded ? FromTicket(result.Principal, result.Properties) : null;
    }

    public static async Task<bool> IsLiveAsync(ConnectDbContext db, Session session)
    {
        var name = session.FamilyId + "." + session.Id;
        var value = await db.UserTokens.Where(x => x.UserId == session.OwnerId && x.LoginProvider == MemberProvider && x.Name == name)
            .Select(x => x.Value).SingleOrDefaultAsync();
        return Alive(value) && value!.Length == 45 && value[13..] == session.DeviceId
            && !await FamilyRevokedAsync(db, session.FamilyId);
    }

    public static async Task<bool> FamilyRevokedAsync(ConnectDbContext db, string family)
    {
        var values = await db.UserTokens.Where(x => x.LoginProvider == FamilyRevocationProvider && x.Name == family)
            .Select(x => x.Value).ToListAsync();
        return values.Any(Alive);
    }

    public static async Task<bool> DeviceWasRevokedAsync(ConnectDbContext db, string family, string device)
    {
        var name = family + "." + device;
        var values = await db.UserTokens.Where(x => x.LoginProvider == DeviceRevocationProvider && x.Name == name)
            .Select(x => x.Value).ToListAsync();
        return values.Any(Alive);
    }

    public static async Task<bool> AddAsync(ConnectDbContext db, UserManager<ConnectUser> users, ConnectUser user,
        AuthenticationProperties properties)
    {
        await PruneAsync(db, user.Id);
        await PruneAsync(db);
        var family = properties.Items[FamilyProperty]!;
        var prefix = family + ".";
        var deviceId = properties.Items[AccountEndpoints.KeyDeviceProperty]!;
        var members = await MembersAsync(db, family);
        var existing = members.FirstOrDefault(x => x.UserId == user.Id && x.Value![13..] == deviceId);
        if (existing is not null) properties.Items[AccountEndpoints.LoginSessionProperty] = existing.Name[prefix.Length..];
        // A fresh key proof renews this device, and the latest shared cookie must outlive
        // the other family members even if the wall clock moved backwards slightly.
        var latestExpiry = members.Select(x => long.Parse(x.Value![..12], CultureInfo.InvariantCulture)).DefaultIfEmpty(0).Max();
        if (latestExpiry > properties.ExpiresUtc!.Value.ToUnixTimeSeconds())
            properties.ExpiresUtc = DateTimeOffset.FromUnixTimeSeconds(latestExpiry);
        if (existing is null && (await db.UserTokens.CountAsync(x => x.UserId == user.Id && (x.LoginProvider == MemberProvider
                || x.LoginProvider == FamilyRevocationProvider || x.LoginProvider == DeviceRevocationProvider)) >= 1024
            || await db.UserTokens.CountAsync(x => x.LoginProvider == MemberProvider && x.UserId == user.Id) >= 256
            || await db.UserTokens.CountAsync(x => x.LoginProvider == MemberProvider && x.Name.StartsWith(prefix)) >= 128)) return false;
        await db.Entry(user).ReloadAsync();
        var value = Expiry(properties.ExpiresUtc!.Value) + ":" + properties.Items[AccountEndpoints.KeyDeviceProperty];
        return (await users.SetAuthenticationTokenAsync(user, MemberProvider,
            prefix + properties.Items[AccountEndpoints.LoginSessionProperty], value)).Succeeded;
    }

    public static async Task<List<IdentityUserToken<string>>> MembersAsync(ConnectDbContext db, string family)
    {
        var prefix = family + ".";
        var members = await db.UserTokens.Where(x => x.LoginProvider == MemberProvider && x.Name.StartsWith(prefix)).ToListAsync();
        return members.Where(x => Alive(x.Value) && x.Value!.Length == 45 && x.Name.Length == 65 && LinkProtocol.IsDeviceId(x.Value[13..])).ToList();
    }

    public static async Task<bool> RevokeAsync(ConnectDbContext db, UserManager<ConnectUser> users, Session current,
        List<IdentityUserToken<string>> members, string? deviceId, TimeSpan lifetime)
    {
        var target = deviceId is null ? members : members.Where(x => x.Value![13..] == deviceId).ToList();
        var markerOwner = deviceId is null ? current.OwnerId : target.FirstOrDefault()?.UserId;
        if (markerOwner is null) return false;
        var user = await users.FindByIdAsync(markerOwner);
        if (user is null) return false;
        await db.Entry(user).ReloadAsync();
        await using var transaction = await db.Database.BeginTransactionAsync();
        var retention = Expiry(DateTimeOffset.UtcNow + lifetime + TimeSpan.FromSeconds(60));
        var provider = deviceId is null ? FamilyRevocationProvider : DeviceRevocationProvider;
        var name = deviceId is null ? current.FamilyId : current.FamilyId + "." + deviceId;
        var value = deviceId is null ? retention : retention + ":" + DateTimeOffset.UtcNow.UtcTicks.ToString(CultureInfo.InvariantCulture);
        if (!(await users.SetAuthenticationTokenAsync(user, provider, name, value)).Succeeded) return false;
        db.UserTokens.RemoveRange(target);
        await db.SaveChangesAsync();
        await transaction.CommitAsync();
        return true;
    }

    public static async Task PruneAsync(ConnectDbContext db, string? ownerId = null)
    {
        var candidates = await db.UserTokens.Where(x => (ownerId == null || x.UserId == ownerId)
            && (x.LoginProvider == MemberProvider || x.LoginProvider == FamilyRevocationProvider
            || x.LoginProvider == DeviceRevocationProvider)).OrderBy(x => x.Value).Take(128).ToListAsync();
        var expired = candidates.Where(x => !Alive(x.Value)).ToArray();
        if (expired.Length == 0) return;
        db.UserTokens.RemoveRange(expired);
        await db.SaveChangesAsync();
    }

    private static bool Alive(string? value) => value is { Length: >= 12 }
        && long.TryParse(value.AsSpan(0, 12), NumberStyles.None, CultureInfo.InvariantCulture, out var expires)
        && expires > DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    private static string Expiry(DateTimeOffset expires) => expires.ToUnixTimeSeconds().ToString("D12", CultureInfo.InvariantCulture);
}
