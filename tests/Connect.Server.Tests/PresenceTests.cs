using System.Net;
using System.Net.Http.Json;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Connect.Server.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Connect.Server.Tests;

public sealed partial class BackendTests
{
    [Fact]
    public async Task StableDeviceLinkIsDisclosedOnlyThroughVaultOrAuthenticatedSession()
    {
        await using var app = await TestApp.StartAsync();
        app.App.Services.GetRequiredService<Microsoft.Extensions.Options.IOptions<ConnectOptions>>().Value.DeviceLinks[app.Keys.Id] = "brain5700";
        Assert.Equal(HttpStatusCode.OK, (await app.RegisterDevice(app.Keys)).StatusCode);
        var browser = new Browser(app);
        using var login = await browser.KeyLogin();
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        Assert.Equal("brain5700", (await login.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("linkSlug").GetString());
        using var account = await browser.Get("/api/account/me");
        Assert.Equal("brain5700", (await account.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("linkSlug").GetString());
        var before = await VaultDatabaseDigest(app);
        var listed = Assert.Single((await ProbeVault(app, app.Keys.VaultToken)).GetProperty("devices").EnumerateArray());
        Assert.Equal("brain5700", listed.GetProperty("linkSlug").GetString());
        Assert.Equal(app.Keys.Record, listed.GetProperty("record").GetString());
        Assert.Equal(before, await VaultDatabaseDigest(app));
        var config = await app.Client.GetStringAsync("/api/config");
        Assert.DoesNotContain("brain5700", config);
        Assert.DoesNotContain(app.Keys.Id, config);
    }

    [Fact]
    public async Task VaultListingFollowsRealHostSocketsWithoutCookiesOrPersistedStateChanges()
    {
        await using var app = await TestApp.StartAsync();
        Assert.Equal(HttpStatusCode.OK, (await app.RegisterDevice(app.Keys)).StatusCode);
        var before = await VaultDatabaseDigest(app);
        Assert.False(Assert.Single((await ProbeVault(app, app.Keys.VaultToken)).GetProperty("devices").EnumerateArray()).GetProperty("online").GetBoolean());
        Assert.Equal(before, await VaultDatabaseDigest(app));

        using var host = await app.HostSocket(app.Keys.HostToken);
        before = await VaultDatabaseDigest(app);
        Assert.True(Assert.Single((await ProbeVault(app, app.Keys.VaultToken)).GetProperty("devices").EnumerateArray()).GetProperty("online").GetBoolean());
        Assert.Equal(before, await VaultDatabaseDigest(app));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await host.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "Owned test complete", timeout.Token);
        var offline = false;
        for (var attempt = 0; attempt < 20; attempt++)
        {
            offline = !Assert.Single((await ProbeVault(app, app.Keys.VaultToken)).GetProperty("devices").EnumerateArray()).GetProperty("online").GetBoolean();
            if (offline) break;
            await Task.Delay(25);
        }
        Assert.True(offline, "A closed host socket must become offline through the vault endpoint.");
        Assert.Equal(before, await VaultDatabaseDigest(app));
    }

    [Fact]
    public async Task VaultListingIsolatesVaultsEnforcesOriginAndIgnoresCookies()
    {
        await using var app = await TestApp.StartAsync();
        using var secondInSameVault = new TestKeys(app.Keys.VaultToken);
        using var otherVault = new TestKeys();
        Assert.Equal(HttpStatusCode.OK, (await app.RegisterDevice(app.Keys)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await app.RegisterDevice(secondInSameVault)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await app.RegisterDevice(otherVault)).StatusCode);

        var mine = (await ProbeVault(app, app.Keys.VaultToken)).GetProperty("devices").EnumerateArray().Select(x => x.GetProperty("deviceId").GetString()).ToArray();
        Assert.Equal(2, mine.Length);
        Assert.Contains(app.Keys.Id, mine);
        Assert.Contains(secondInSameVault.Id, mine);
        Assert.DoesNotContain(otherVault.Id, mine);

        using var foreign = await VaultPost(app, new { vaultToken = app.Keys.VaultToken }, origin: "https://foreign.test");
        Assert.Equal(HttpStatusCode.Forbidden, foreign.StatusCode);
        using var bad = await VaultPost(app, new { vaultToken = "short" });
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        using var withStaleCookie = await VaultPost(app, new { vaultToken = app.Keys.VaultToken }, cookie: "__Host-tlbx-connect=stale");
        Assert.Equal(HttpStatusCode.OK, withStaleCookie.StatusCode);
        Assert.DoesNotContain("Set-Cookie", withStaleCookie.Headers.Select(x => x.Key));
    }

    private static async Task<JsonElement> ProbeVault(TestApp app, string vaultToken)
    {
        using var response = await VaultPost(app, new { vaultToken });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.DoesNotContain("Set-Cookie", response.Headers.Select(x => x.Key));
        return await response.Content.ReadFromJsonAsync<JsonElement>();
    }

    private static Task<HttpResponseMessage> VaultPost(TestApp app, object body, string? cookie = null, string origin = TestApp.Origin)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "/api/v2/vault") { Content = JsonContent.Create(body) };
        request.Headers.Add("Origin", origin);
        if (cookie is not null) request.Headers.Add("Cookie", cookie);
        return app.Client.SendAsync(request);
    }

    private static async Task<string> VaultDatabaseDigest(TestApp app)
    {
        using var scope = app.App.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ConnectDbContext>();
        var snapshot = new
        {
            users = await db.Users.AsNoTracking().OrderBy(x => x.Id).Select(x => new { x.Id, x.SecurityStamp }).ToListAsync(),
            devices = await db.Devices.AsNoTracking().OrderBy(x => x.Id).Select(x => new { x.Id, x.OwnerId, x.VaultHash, x.TokenHash, x.Record }).ToListAsync(),
            tokens = await db.UserTokens.AsNoTracking().OrderBy(x => x.UserId).ThenBy(x => x.LoginProvider).ThenBy(x => x.Name).Select(x => new { x.UserId, x.LoginProvider, x.Name, x.Value }).ToListAsync(),
        };
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(snapshot))));
    }
}
