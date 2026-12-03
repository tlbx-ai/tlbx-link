using System.Net;
using System.Net.Http.Json;
using System.Net.WebSockets;
using System.Text.Json;
using Connect.Server.Data;
using Connect.Server.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;

namespace Connect.Server.Tests;

public sealed partial class BackendTests
{
    [Fact]
    public async Task OneCookieJarCanSwitchAThenBThenAWithIndependentHostAndAccessKeysAndKeepBothPeers()
    {
        await using var app = await TestApp.StartAsync();
        using var keysB = new TestKeys(app.Keys.VaultToken);
        Assert.NotEqual(app.Keys.Id, keysB.Id);
        Assert.NotEqual(app.Keys.HostToken, keysB.HostToken);
        var browser = new Browser(app);
        await browser.Me();
        Assert.Equal(HttpStatusCode.OK, (await browser.RegisterAndLogin()).StatusCode);
        var accountA = await browser.Me();
        Assert.Equal(app.Keys.Id, accountA.GetProperty("deviceId").GetString());
        var cookieA = new Browser(app); cookieA.CopyCookiesFrom(browser);

        Assert.Equal(HttpStatusCode.OK, (await app.RegisterDevice(keysB)).StatusCode);
        var tokenA = await app.HostCredentials(browser);
        using var hostA = await app.HostSocket(tokenA.GetProperty("deviceToken").GetString()!);
        var tokenB = await app.HostCredentials(keysB);
        using var hostB = await app.HostSocket(tokenB.GetProperty("deviceToken").GetString()!);
        var connectionA = await browser.Post("/api/connections", new { deviceId = app.Keys.Id });
        Assert.Equal(HttpStatusCode.OK, connectionA.StatusCode);
        var idA = (await connectionA.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("connectionId").GetString()!;
        using var peerA = await app.BrowserSocket(browser, idA); await Receive(hostA);

        Assert.Equal(HttpStatusCode.OK, (await browser.KeyLogin(keysB)).StatusCode);
        var accountB = await browser.Me();
        Assert.Equal(keysB.Id, accountB.GetProperty("deviceId").GetString());
        Assert.NotEqual(accountA.GetProperty("id").GetString(), accountB.GetProperty("id").GetString());
        var cookieB = new Browser(app); cookieB.CopyCookiesFrom(browser);
        Assert.Equal(cookieA.AuthenticationTicket().Properties.Items[KeySessions.FamilyProperty],
            browser.AuthenticationTicket().Properties.Items[KeySessions.FamilyProperty]);
        Assert.Equal(HttpStatusCode.NotFound, (await browser.Post("/api/connections", new { deviceId = app.Keys.Id })).StatusCode);
        var connectionB = await browser.Post("/api/connections", new { deviceId = keysB.Id });
        Assert.Equal(HttpStatusCode.OK, connectionB.StatusCode);
        var idB = (await connectionB.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("connectionId").GetString()!;
        using var peerB = await app.BrowserSocket(browser, idB); await Receive(hostB);

        // This is the actual public challenge/authenticate route under B's cookie and CSRF token.
        Assert.Equal(HttpStatusCode.OK, (await browser.KeyLogin(app.Keys)).StatusCode);
        var returnedA = await browser.Me();
        Assert.Equal(app.Keys.Id, returnedA.GetProperty("deviceId").GetString());
        Assert.Equal(accountA.GetProperty("id").GetString(), returnedA.GetProperty("id").GetString());
        var listed = await (await browser.Get("/api/devices")).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(app.Keys.Id, Assert.Single(listed.EnumerateArray()).GetProperty("id").GetString());
        Assert.Equal(HttpStatusCode.NotFound, (await browser.Post("/api/connections", new { deviceId = keysB.Id })).StatusCode);
        var reconnectedA = await browser.Post("/api/connections", new { deviceId = app.Keys.Id });
        Assert.Equal(HttpStatusCode.OK, reconnectedA.StatusCode);
        var newIdA = (await reconnectedA.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("connectionId").GetString()!;
        using var newPeerA = await app.BrowserSocket(browser, newIdA); await Receive(hostA);
        Assert.True((await cookieA.Me()).GetProperty("authenticated").GetBoolean());
        Assert.True((await cookieB.Me()).GetProperty("authenticated").GetBoolean());
        await Send(peerA, new { type = "candidate", candidate = "candidate:A-after-switch", sdpMid = "0", sdpMLineIndex = 0 });
        Assert.Equal(idA, (await Receive(hostA)).GetProperty("connectionId").GetString());
        await Send(peerB, new { type = "candidate", candidate = "candidate:B-after-switch", sdpMid = "0", sdpMLineIndex = 0 });
        Assert.Equal(idB, (await Receive(hostB)).GetProperty("connectionId").GetString());
        // Fragment in the middle of a UTF-8 scalar, then reuse the receive buffer.
        const string sdp = "v=0\r\ns=fragmented € offer\r\n";
        var bytes = JsonSerializer.SerializeToUtf8Bytes(new { type = "offer", sdp }, new JsonSerializerOptions
        { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
        var split = Array.IndexOf(bytes, (byte)0xe2) + 1;
        await peerB.SendAsync(bytes.AsMemory(0, split), WebSocketMessageType.Text, false, default);
        await peerB.SendAsync(bytes.AsMemory(split), WebSocketMessageType.Text, true, default);
        Assert.Equal(sdp, (await Receive(hostB)).GetProperty("sdp").GetString());
        await Send(peerB, new { type = "candidate", candidate = "candidate:after-fragment" });
        Assert.Equal("candidate:after-fragment", (await Receive(hostB)).GetProperty("candidate").GetString());

    }

    [Fact]
    public async Task AThenBRemainLiveAndGlobalLogoutRevokesBothCookiesAndPeersButNotAnotherBrowserFamily()
    {
        await using var app = await TestApp.StartAsync(); using var keysB = new TestKeys();
        var a = new Browser(app); await a.Me(); await a.RegisterAndLogin(); await a.Me();
        var registration = new Browser(app); await registration.Me();
        Assert.Equal(HttpStatusCode.OK, (await app.RegisterDevice(keysB)).StatusCode);
        var b = new Browser(app); b.CopyCookiesFrom(a); await b.KeyLogin(keysB); await b.Me();
        var family = a.AuthenticationTicket().Properties.Items[KeySessions.FamilyProperty];
        Assert.True(family == b.AuthenticationTicket().Properties.Items[KeySessions.FamilyProperty], "A protected family must survive the A to B cookie switch.");
        Assert.True(a.AuthenticationTicket().Properties.Items[AccountEndpoints.LoginSessionProperty]
            != b.AuthenticationTicket().Properties.Items[AccountEndpoints.LoginSessionProperty]);
        Assert.True((await a.Me()).GetProperty("authenticated").GetBoolean());
        Assert.Equal(app.Keys.Id, (await a.Me()).GetProperty("deviceId").GetString());
        Assert.Equal(keysB.Id, (await b.Me()).GetProperty("deviceId").GetString());
        var other = new Browser(app); await other.Me(); await other.KeyLogin(); await other.Me();
        Assert.True(family != other.AuthenticationTicket().Properties.Items[KeySessions.FamilyProperty]);
        var tokenA = await app.HostCredentials(a);
        using var hostA = await app.HostSocket(tokenA.GetProperty("deviceToken").GetString()!);
        var tokenB = await app.HostCredentials(keysB);
        using var hostB = await app.HostSocket(tokenB.GetProperty("deviceToken").GetString()!);
        var idA = (await (await a.Post("/api/connections", new { deviceId = app.Keys.Id })).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("connectionId").GetString()!;
        using var socketA = await app.BrowserSocket(a, idA); await Receive(hostA);
        var idB = (await (await b.Post("/api/connections", new { deviceId = keysB.Id })).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("connectionId").GetString()!;
        using var socketB = await app.BrowserSocket(b, idB); await Receive(hostB);
        var otherId = (await (await other.Post("/api/connections", new { deviceId = app.Keys.Id })).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("connectionId").GetString()!;
        using var otherSocket = await app.BrowserSocket(other, otherId); await Receive(hostA);
        var savedA = new Browser(app); savedA.CopyCookiesFrom(a);
        var savedB = new Browser(app); savedB.CopyCookiesFrom(b);
        Assert.Equal(HttpStatusCode.NoContent, (await b.Post("/api/account/logout", new { })).StatusCode);
        Assert.Equal(idA, (await Receive(hostA)).GetProperty("connectionId").GetString());
        Assert.Equal(idB, (await Receive(hostB)).GetProperty("connectionId").GetString());
        await AssertSocketClosed(socketA); await AssertSocketClosed(socketB);
        Assert.False((await savedA.Me()).GetProperty("authenticated").GetBoolean());
        Assert.False((await savedB.Me()).GetProperty("authenticated").GetBoolean());
        await Send(otherSocket, new { type = "candidate", candidate = "candidate:other-family", sdpMid = "0", sdpMLineIndex = 0 });
        Assert.Equal(otherId, (await Receive(hostA)).GetProperty("connectionId").GetString());
        await using var restarted = await app.RestartAsync();
        var replayA = new Browser(restarted); replayA.CopyCookiesFrom(a);
        var replayB = new Browser(restarted); replayB.CopyCookiesFrom(savedB);
        Assert.False((await replayA.Me()).GetProperty("authenticated").GetBoolean());
        Assert.False((await replayB.Me()).GetProperty("authenticated").GetBoolean());
        var preserved = new Browser(restarted); preserved.CopyCookiesFrom(other);
        Assert.True((await preserved.Me()).GetProperty("authenticated").GetBoolean());
    }

    [Fact]
    public async Task ForgetAUnderCookieBRevokesOnlyAFamilySessionsAndRejectsAnOlderAProof()
    {
        await using var app = await TestApp.StartAsync(); using var keysB = new TestKeys(); using var foreignKeys = new TestKeys();
        var a = new Browser(app); await a.Me(); await a.RegisterAndLogin(); await a.Me();
        var registrar = new Browser(app); await registrar.Me();
        await app.RegisterDevice(keysB);
        await app.RegisterDevice(foreignKeys);
        var b = new Browser(app); b.CopyCookiesFrom(a); await b.KeyLogin(keysB); await b.Me();
        var tokenA = await app.HostCredentials(a); using var hostA = await app.HostSocket(tokenA.GetProperty("deviceToken").GetString()!);
        var tokenB = await app.HostCredentials(keysB);
        using var hostB = await app.HostSocket(tokenB.GetProperty("deviceToken").GetString()!);
        var idA = (await (await a.Post("/api/connections", new { deviceId = app.Keys.Id })).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("connectionId").GetString()!;
        using var socketA = await app.BrowserSocket(a, idA); await Receive(hostA);
        var idB = (await (await b.Post("/api/connections", new { deviceId = keysB.Id })).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("connectionId").GetString()!;
        using var socketB = await app.BrowserSocket(b, idB); await Receive(hostB);
        var bCookie = b.AuthenticationCookie;
        var oldASid = a.AuthenticationTicket().Properties.Items[AccountEndpoints.LoginSessionProperty];
        Assert.Equal(HttpStatusCode.BadRequest, (await b.Post("/api/account/logout-device", new { deviceId = "bad" })).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await b.Post("/api/account/logout-device", new { deviceId = foreignKeys.Id })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await b.Post("/api/account/logout-device", new { deviceId = app.Keys.Id }, csrf: false)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await b.Post("/api/account/logout-device", new { deviceId = app.Keys.Id }, origin: "https://foreign.test")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await b.Post("/api/account/logout-device", new { deviceId = app.Keys.Id })).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await b.Post("/api/account/logout-device", new { deviceId = app.Keys.Id })).StatusCode);
        Assert.Equal(idA, (await Receive(hostA)).GetProperty("connectionId").GetString()); await AssertSocketClosed(socketA);
        Assert.False((await a.Me()).GetProperty("authenticated").GetBoolean());
        Assert.True((await b.Me()).GetProperty("authenticated").GetBoolean());
        Assert.True(b.AuthenticationCookie == bCookie, "Targeted A removal must preserve the existing B cookie.");
        await Send(socketB, new { type = "candidate", candidate = "candidate:B-still-live", sdpMid = "0", sdpMLineIndex = 0 });
        Assert.Equal(idB, (await Receive(hostB)).GetProperty("connectionId").GetString());
        // An explicit fresh login can add A again; B remains independently authorized.
        var savedB = new Browser(app); savedB.CopyCookiesFrom(b);
        Assert.Equal(HttpStatusCode.OK, (await b.KeyLogin()).StatusCode);
        Assert.True(b.AuthenticationTicket().Properties.Items[AccountEndpoints.LoginSessionProperty] != oldASid,
            "A fresh login after explicit forgetting must allocate a new membership SID.");
        Assert.True((await savedB.Me()).GetProperty("authenticated").GetBoolean());
    }

    [Fact]
    public async Task ConcurrentSignInAndGlobalLogoutCannotLeaveAnAuthorizedFamilyMember()
    {
        await using var app = await TestApp.StartAsync(); using var keysB = new TestKeys();
        var a = new Browser(app); await a.Me(); await a.RegisterAndLogin(); await a.Me();
        await app.RegisterDevice(keysB);
        var b = new Browser(app); b.CopyCookiesFrom(a); await b.Me();
        var authentication = b.Post("/api/keys/authenticate", new { deviceId = keysB.Id, vaultToken = keysB.VaultToken });
        var logout = a.Post("/api/account/logout", new { });
        var results = await Task.WhenAll(authentication, logout);
        Assert.Equal(HttpStatusCode.NoContent, results[1].StatusCode);
        Assert.Contains(results[0].StatusCode, new[] { HttpStatusCode.OK, HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden });
        Assert.False((await a.Me()).GetProperty("authenticated").GetBoolean());
        Assert.False((await b.Me()).GetProperty("authenticated").GetBoolean());
        using var scope = app.App.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ConnectDbContext>();
        Assert.Empty(await db.UserTokens.Where(x => x.LoginProvider == KeySessions.MemberProvider).ToListAsync());
    }

    [Fact]
    public async Task LoginPrunesExpiredMembershipAndReusesExistingMemberAtTheFamilyCap()
    {
        await using var app = await TestApp.StartAsync();
        var browser = new Browser(app); await browser.Me(); await browser.RegisterAndLogin(); await browser.Me();
        var family = browser.AuthenticationTicket().Properties.Items[KeySessions.FamilyProperty]!;
        string owner;
        using (var scope = app.App.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ConnectDbContext>();
            owner = (await db.Users.SingleAsync()).Id;
            db.UserTokens.Add(new Microsoft.AspNetCore.Identity.IdentityUserToken<string>
            {
                UserId = owner, LoginProvider = KeySessions.MemberProvider, Name = family + "." + Guid.NewGuid().ToString("N"),
                Value = "000000000001:" + app.Keys.Id
            });
            await db.SaveChangesAsync();
        }
        Assert.Equal(HttpStatusCode.OK, (await browser.KeyLogin()).StatusCode); await browser.Me();
        using (var scope = app.App.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ConnectDbContext>();
            Assert.DoesNotContain(await db.UserTokens.Where(x => x.LoginProvider == KeySessions.MemberProvider).ToListAsync(),
                x => x.Value!.StartsWith("000000000001:"));
            var current = await db.UserTokens.CountAsync(x => x.LoginProvider == KeySessions.MemberProvider);
            for (var index = current; index < 128; index++) db.UserTokens.Add(new Microsoft.AspNetCore.Identity.IdentityUserToken<string>
            {
                UserId = owner, LoginProvider = KeySessions.MemberProvider, Name = family + "." + Guid.NewGuid().ToString("N"),
                Value = DateTimeOffset.UtcNow.AddHours(8).ToUnixTimeSeconds().ToString("D12") + ":" + app.Keys.Id
            });
            await db.SaveChangesAsync();
        }
        Assert.Equal(HttpStatusCode.OK, (await browser.KeyLogin()).StatusCode);
    }

    [Fact]
    public async Task Over128AlternatingFreshProofsReuseTwoRowsRefreshLatestExpiryAndKeepOldCookiesAndPeers()
    {
        await using var app = await TestApp.StartAsync(); using var keysB = new TestKeys();
        var a = new Browser(app); await a.Me(); await a.RegisterAndLogin(); await a.Me();
        await app.RegisterDevice(keysB);
        var b = new Browser(app); b.CopyCookiesFrom(a); await b.KeyLogin(keysB); await b.Me();
        var oldA = new Browser(app); oldA.CopyCookiesFrom(a);
        var oldB = new Browser(app); oldB.CopyCookiesFrom(b);
        var expiringCopy = new Browser(app); expiringCopy.CopyCookiesFrom(a);
        expiringCopy.SetTicketTimes(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddSeconds(2));
        var shortExpiry = expiringCopy.AuthenticationTicket().Properties.ExpiresUtc!.Value;
        var ticketA = a.AuthenticationTicket(); var ticketB = b.AuthenticationTicket();
        var originalExpiryA = ticketA.Properties.ExpiresUtc;
        var sidA = ticketA.Properties.Items[AccountEndpoints.LoginSessionProperty];
        var sidB = ticketB.Properties.Items[AccountEndpoints.LoginSessionProperty];
        var family = ticketA.Properties.Items[KeySessions.FamilyProperty]!;
        var tokenA = await app.HostCredentials(a); using var hostA = await app.HostSocket(tokenA.GetProperty("deviceToken").GetString()!);
        var tokenB = await app.HostCredentials(keysB);
        using var hostB = await app.HostSocket(tokenB.GetProperty("deviceToken").GetString()!);
        var idA = (await (await a.Post("/api/connections", new { deviceId = app.Keys.Id })).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("connectionId").GetString()!;
        using var socketA = await app.BrowserSocket(a, idA); await Receive(hostA);
        var idB = (await (await b.Post("/api/connections", new { deviceId = keysB.Id })).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("connectionId").GetString()!;
        using var socketB = await app.BrowserSocket(b, idB); await Receive(hostB);
        using (var scope = app.App.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ConnectDbContext>();
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ConnectUser>>();
            var gates = app.App.Services.GetRequiredService<AuthGates>();
            var devices = await db.Devices.AsNoTracking().ToDictionaryAsync(x => x.Id);
            // Simulate B having just authenticated before a small backwards wall-clock correction.
            var ahead = DateTimeOffset.UtcNow.AddHours(8).AddSeconds(2).ToUnixTimeSeconds();
            var bRow = await db.UserTokens.SingleAsync(x => x.LoginProvider == KeySessions.MemberProvider && x.Name == family + "." + sidB);
            bRow.Value = ahead.ToString("D12") + ":" + keysB.Id;
            await db.SaveChangesAsync();
            await gates.SessionGate.WaitAsync();
            try
            {
                for (var index = 0; index < 260; index++)
                {
                    var isA = index % 2 == 0; var keys = isA ? app.Keys : keysB;
                    var device = devices[keys.Id];
                    Assert.Equal(device.VaultHash, LinkProtocol.VaultHash(keys.VaultToken));
                    var properties = new AuthenticationProperties
                    {
                        AllowRefresh = false, IssuedUtc = DateTimeOffset.UtcNow, ExpiresUtc = DateTimeOffset.UtcNow.AddHours(8)
                    };
                    properties.Items[KeySessions.FamilyProperty] = family;
                    properties.Items[AccountEndpoints.KeyDeviceProperty] = device.Id;
                    properties.Items[AccountEndpoints.LoginSessionProperty] = Guid.NewGuid().ToString("N");
                    var user = (await users.FindByIdAsync(device.OwnerId))!;
                    Assert.True(await KeySessions.AddAsync(db, users, user, properties));
                    Assert.True(properties.Items[AccountEndpoints.LoginSessionProperty] == (isA ? sidA : sidB));
                    Assert.True(properties.ExpiresUtc!.Value.ToUnixTimeSeconds() >= ahead,
                        "The latest shared cookie must not expire before B's live membership.");
                    var ticket = new AuthenticationTicket((isA ? ticketA : ticketB).Principal, properties, IdentityConstants.ApplicationScheme);
                    (isA ? a : b).ReplaceTicket(ticket);
                }
            }
            finally { gates.SessionGate.Release(); }
            Assert.Equal(2, await db.UserTokens.CountAsync(x => x.LoginProvider == KeySessions.MemberProvider));
        }
        Assert.Equal(originalExpiryA, oldA.AuthenticationTicket().Properties.ExpiresUtc);
        Assert.True((await oldA.Me()).GetProperty("authenticated").GetBoolean());
        Assert.True((await oldB.Me()).GetProperty("authenticated").GetBoolean());
        var untilShortExpiry = shortExpiry - DateTimeOffset.UtcNow + TimeSpan.FromMilliseconds(100);
        if (untilShortExpiry > TimeSpan.Zero) await Task.Delay(untilShortExpiry);
        Assert.False((await expiringCopy.Me()).GetProperty("authenticated").GetBoolean());
        Assert.True((await a.Me()).GetProperty("authenticated").GetBoolean());
        Assert.True((await b.Me()).GetProperty("authenticated").GetBoolean());
        await Send(socketA, new { type = "candidate", candidate = "candidate:A-after260proofs", sdpMid = "0", sdpMLineIndex = 0 });
        Assert.Equal(idA, (await Receive(hostA)).GetProperty("connectionId").GetString());
        await Send(socketB, new { type = "candidate", candidate = "candidate:B-after260proofs", sdpMid = "0", sdpMLineIndex = 0 });
        Assert.Equal(idB, (await Receive(hostB)).GetProperty("connectionId").GetString());
        await b.Me();
        Assert.Equal(HttpStatusCode.NoContent, (await b.Post("/api/account/logout", new { })).StatusCode);
        await Receive(hostA); await Receive(hostB); await AssertSocketClosed(socketA); await AssertSocketClosed(socketB);
        Assert.False((await oldA.Me()).GetProperty("authenticated").GetBoolean());
        Assert.False((await oldB.Me()).GetProperty("authenticated").GetBoolean());
    }

    [Fact]
    public async Task MissingOrMalformedFamilyAndMissingMembershipAreRejected()
    {
        await using var app = await TestApp.StartAsync();
        var original = new Browser(app); await original.Me(); await original.RegisterAndLogin(); await original.Me();
        foreach (var invalid in new string?[] { null, "", "not-a-family" })
        {
            var copy = new Browser(app); copy.CopyCookiesFrom(original);
            var ticket = copy.AuthenticationTicket();
            if (invalid is null) ticket.Properties.Items.Remove(KeySessions.FamilyProperty);
            else ticket.Properties.Items[KeySessions.FamilyProperty] = invalid;
            copy.ReplaceTicket(ticket);
            Assert.False((await copy.Me()).GetProperty("authenticated").GetBoolean());
        }
        using (var scope = app.App.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ConnectDbContext>();
            await db.UserTokens.Where(x => x.LoginProvider == KeySessions.MemberProvider).ExecuteDeleteAsync();
        }
        Assert.False((await original.Me()).GetProperty("authenticated").GetBoolean());
    }
}
