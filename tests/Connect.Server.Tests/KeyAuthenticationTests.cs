using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Connect.Server.Data;
using Connect.Server.Security;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Connect.Server.Tests;

public sealed partial class BackendTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LoginReturnsCommittedIdentityAndCsrfUsableWithoutAnotherAccountRequest(bool switchDevice)
    {
        await using var app = await TestApp.StartAsync();
        var browser = new Browser(app); await browser.Me();
        var response = await browser.RegisterAndLogin();
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var account = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(account.GetProperty("authenticated").GetBoolean());
        Assert.Equal(app.Keys.Id, account.GetProperty("deviceId").GetString());
        Assert.False(string.IsNullOrEmpty(account.GetProperty("csrfToken").GetString()));
        browser.UseAccount(account);
        using var next = new TestKeys(app.Keys.VaultToken);
        if (switchDevice)
        {
            Assert.Equal(HttpStatusCode.OK, (await app.RegisterDevice(next)).StatusCode);
            var switched = await browser.KeyLogin(next);
            Assert.Equal(HttpStatusCode.OK, switched.StatusCode);
            var nextAccount = await switched.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(next.Id, nextAccount.GetProperty("deviceId").GetString());
            browser.UseAccount(nextAccount);
        }
        Assert.Equal(HttpStatusCode.NoContent, (await browser.Post("/api/account/logout", new { })).StatusCode);
        Assert.False((await browser.Me()).GetProperty("authenticated").GetBoolean());
    }

    [Fact]
    public async Task V2RegistrationStoresOnlyHashesAndEncryptedRecordAndBlocksForeignVaultOverwrite()
    {
        await using var app = await TestApp.StartAsync();
        using var foreign = new TestKeys();
        var registered = await app.RegisterDevice(app.Keys);
        Assert.Equal(HttpStatusCode.OK, registered.StatusCode);
        var body = await registered.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(app.Keys.Id, body.GetProperty("deviceId").GetString());
        Assert.False(body.TryGetProperty("deviceToken", out _));
        // Same vault may update its record and host token.
        var updatedRecord = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(64));
        var updatedToken = SecurityPolicy.NewToken();
        Assert.Equal(HttpStatusCode.OK, (await app.Client.PostAsJsonAsync("/api/v2/devices",
            app.Keys.Registration(record: updatedRecord, hostToken: updatedToken))).StatusCode);
        // Different vault cannot claim the same device ID.
        Assert.Equal(HttpStatusCode.Conflict, (await app.Client.PostAsJsonAsync("/api/v2/devices",
            app.Keys.Registration(vaultToken: foreign.VaultToken))).StatusCode);
        using var scope = app.App.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ConnectDbContext>();
        var device = await db.Devices.SingleAsync();
        var user = await db.Users.SingleAsync();
        Assert.Equal(user.Id, device.OwnerId);
        Assert.Equal(LinkProtocol.VaultHash(app.Keys.VaultToken), device.VaultHash);
        Assert.Equal(SecurityPolicy.Hash(updatedToken), device.TokenHash);
        Assert.Equal(updatedRecord, device.Record);
        Assert.NotEqual(app.Keys.VaultToken, device.VaultHash);
        Assert.NotEqual(updatedToken, device.TokenHash);
        Assert.Equal(user.Id, user.UserName);
        Assert.Null(user.PasswordHash);
        Assert.Null(db.Model.FindEntityType(typeof(ConnectUser))!.FindProperty(nameof(ConnectUser.Email)));
    }

    [Theory]
    [InlineData("vault")]
    [InlineData("id")]
    [InlineData("hostToken")]
    [InlineData("record")]
    public async Task V2RegistrationRejectsMalformedInputs(string mutation)
    {
        await using var app = await TestApp.StartAsync();
        var payload = mutation switch
        {
            "vault" => app.Keys.Registration(vaultToken: "short"),
            "id" => app.Keys.Registration(deviceId: "not-a-device-id"),
            "hostToken" => app.Keys.Registration(hostToken: "short"),
            _ => app.Keys.Registration(record: "AAAA")
        };
        Assert.Equal(HttpStatusCode.BadRequest, (await app.Client.PostAsJsonAsync("/api/v2/devices", payload)).StatusCode);
        using var scope = app.App.Services.CreateScope();
        Assert.Empty(await scope.ServiceProvider.GetRequiredService<ConnectDbContext>().Users.ToListAsync());
    }

    [Fact]
    public async Task BrowserAuthRequiresCsrfAndOriginWhileHostRegistrationRejectsForeignOrigin()
    {
        await using var app = await TestApp.StartAsync();
        var browser = new Browser(app); await browser.Me();
        using var foreignReg = new HttpRequestMessage(HttpMethod.Post, "/api/v2/devices") { Content = JsonContent.Create(app.Keys.Registration()) };
        foreignReg.Headers.Add("Origin", "https://foreign.test");
        Assert.Equal(HttpStatusCode.Forbidden, (await app.Client.SendAsync(foreignReg)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await app.RegisterDevice(app.Keys)).StatusCode);
        var auth = new { deviceId = app.Keys.Id, vaultToken = app.Keys.VaultToken };
        Assert.Equal(HttpStatusCode.Forbidden, (await app.Client.PostAsJsonAsync("/api/keys/authenticate", auth)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.Post("/api/keys/authenticate", auth, csrf: false)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.Post("/api/keys/authenticate", auth, origin: "https://workspace.connect.test")).StatusCode);
        using var wrongVault = new TestKeys();
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.Post("/api/keys/authenticate", new { deviceId = app.Keys.Id, vaultToken = wrongVault.VaultToken })).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await browser.Post("/api/keys/authenticate", auth)).StatusCode);
        foreach (var origin in new[] { "https://workspace.connect.test", "https://preview.connect.test" })
            Assert.Equal(HttpStatusCode.NotFound, (await browser.Get(origin + "/api/account/me")).StatusCode);
    }

    [Fact]
    public async Task BrowserIdentityIsScopedToOneDeviceAndMissingDevicePropertyIsRejected()
    {
        await using var app = await TestApp.StartAsync(); using var secondKeys = new TestKeys();
        var first = new Browser(app); var second = new Browser(app);
        await first.Me(); await first.RegisterAndLogin(); await first.Me();
        await second.Me(); Assert.Equal(HttpStatusCode.OK, (await app.RegisterDevice(secondKeys)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await second.KeyLogin(secondKeys)).StatusCode); await second.Me();
        var devices = await (await first.Get("/api/devices")).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(app.Keys.Id, Assert.Single(devices.EnumerateArray()).GetProperty("id").GetString());
        Assert.Equal(HttpStatusCode.NotFound, (await first.Post("/api/connections", new { deviceId = secondKeys.Id })).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await first.Delete("/api/devices/" + secondKeys.Id)).StatusCode);
        var me = await first.Me();
        Assert.Equal(app.Keys.Id, me.GetProperty("deviceId").GetString());
        Assert.False(me.TryGetProperty("email", out _)); Assert.False(me.TryGetProperty("name", out _));
        var ticket = first.AuthenticationTicket(); ticket.Properties.Items.Remove(AccountEndpoints.KeyDeviceProperty); first.ReplaceTicket(ticket);
        Assert.False((await first.Me()).GetProperty("authenticated").GetBoolean());
        Assert.Equal(HttpStatusCode.Unauthorized, (await first.Get("/api/devices")).StatusCode);
        Assert.True((await second.Me()).GetProperty("authenticated").GetBoolean());
    }

    [Theory]
    [InlineData("/api/account/bootstrap")]
    [InlineData("/api/account/login")]
    [InlineData("/api/keys/register")]
    [InlineData("/api/keys/challenge")]
    [InlineData("/api/keys/presence/challenge")]
    [InlineData("/api/keys/presence")]
    public async Task SupersededPublicAuthenticationRoutesAreGone(string path)
    {
        await using var app = await TestApp.StartAsync();
        Assert.Equal(HttpStatusCode.NotFound, (await app.Client.PostAsJsonAsync(path, new { })).StatusCode);
    }

    [Fact]
    public async Task Http2ConnectWebSocketRequestsReachTheSameAuthenticatedHandlersAsHttp1Get()
    {
        await using var app = await TestApp.StartAsync();
        var browser = new Browser(app); await browser.Me(); await browser.RegisterAndLogin(); await browser.Me();
        using var host = new HttpRequestMessage(HttpMethod.Connect, "/ws/device") { Version = HttpVersion.Version20 };
        host.Headers.Authorization = new("Bearer", app.Keys.HostToken);
        Assert.Equal(HttpStatusCode.BadRequest, (await app.Client.SendAsync(host)).StatusCode);
        using var peer = new HttpRequestMessage(HttpMethod.Connect, "/ws/browser/" + new string('a', 32)) { Version = HttpVersion.Version20 };
        peer.Headers.Add("Cookie", browser.Cookies); peer.Headers.Add("Origin", TestApp.Origin);
        Assert.Equal(HttpStatusCode.BadRequest, (await app.Client.SendAsync(peer)).StatusCode);
        using var foreign = new HttpRequestMessage(HttpMethod.Connect, "/ws/browser/" + new string('a', 32)) { Version = HttpVersion.Version20 };
        foreign.Headers.Add("Cookie", browser.Cookies); foreign.Headers.Add("Origin", "https://foreign.test");
        Assert.Equal(HttpStatusCode.Forbidden, (await app.Client.SendAsync(foreign)).StatusCode);
    }

    [Fact]
    public async Task HostBearerRevocationRemovesOnlyItsRegistrationAndRejectsForeignOrigin()
    {
        await using var app = await TestApp.StartAsync();
        var browser = new Browser(app); await browser.Me(); await browser.RegisterAndLogin(); await browser.Me();
        var token = app.Keys.HostToken;
        using var host = await app.HostSocket(token);
        var connection = await (await browser.Post("/api/connections", new { deviceId = app.Keys.Id })).Content.ReadFromJsonAsync<JsonElement>();
        using var socket = await app.BrowserSocket(browser, connection.GetProperty("connectionId").GetString()!);
        await Receive(host);
        using var foreign = new HttpRequestMessage(HttpMethod.Post, "/api/keys/revoke");
        foreign.Headers.Authorization = new("Bearer", token); foreign.Headers.Add("Origin", "https://foreign.test");
        Assert.Equal(HttpStatusCode.Forbidden, (await app.Client.SendAsync(foreign)).StatusCode);
        using var revoke = new HttpRequestMessage(HttpMethod.Post, "/api/keys/revoke"); revoke.Headers.Authorization = new("Bearer", token);
        Assert.Equal(HttpStatusCode.NoContent, (await app.Client.SendAsync(revoke)).StatusCode);
        await AssertSocketClosed(socket);
        Assert.False((await browser.Me()).GetProperty("authenticated").GetBoolean());
        using var repeated = new HttpRequestMessage(HttpMethod.Post, "/api/keys/revoke"); repeated.Headers.Authorization = new("Bearer", token);
        Assert.Equal(HttpStatusCode.Unauthorized, (await app.Client.SendAsync(repeated)).StatusCode);
        using var scope = app.App.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ConnectDbContext>();
        Assert.Empty(await db.Devices.ToListAsync());
        Assert.Single(await db.Users.ToListAsync());
    }

    private sealed class TestKeys : IDisposable
    {
        public string Id { get; } = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        public string VaultToken { get; }
        public string HostToken { get; } = SecurityPolicy.NewToken();
        public string Record { get; } = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(48));
        public TestKeys(string? vaultToken = null) => VaultToken = vaultToken ?? WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        public object Registration(string? record = null, string? hostToken = null, string? vaultToken = null, string? deviceId = null) =>
            new { vaultToken = vaultToken ?? VaultToken, deviceId = deviceId ?? Id, hostToken = hostToken ?? HostToken, record = record ?? Record };
        public void Dispose() { }
    }

    private sealed class TestClock : TimeProvider
    {
        private DateTimeOffset _now = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan amount) => _now += amount;
    }
}
