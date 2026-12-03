using System.Net;
using System.Net.Http.Json;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Connect.Server.Data;
using Connect.Server.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.FileProviders;

namespace Connect.Server.Tests;

public sealed partial class BackendTests
{
    [Theory]
    [InlineData("https://connect.test", "https://connect.test", "https://preview.connect.test")]
    [InlineData("https://connect.test", "https://workspace.connect.test", "https://connect.test")]
    [InlineData("https://connect.test", "https://workspace.connect.test", "https://workspace.connect.test")]
    public async Task ProductionRejectsAnySharedAccountWorkspaceOrPreviewOrigin(string publicOrigin, string workspaceOrigin, string previewOrigin)
    {
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => ConnectApplication.BuildAsync([], builder =>
        {
            builder.Environment.EnvironmentName = "Production";
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Connect:PublicOrigin"] = publicOrigin,
                ["Connect:WorkspaceOrigin"] = workspaceOrigin,
                ["Connect:PreviewOrigin"] = previewOrigin
            });
        }));
        Assert.Contains("distinct", error.Message);
    }

    [Fact]
    public async Task LogoutClosesOnlyTheCurrentCookieSessionAcrossItsTabsAndKeepsAnotherBrowserLive()
    {
        await using var app = await TestApp.StartAsync();
        var first = new Browser(app);
        await first.Me();
        Assert.Equal(HttpStatusCode.OK, (await first.RegisterAndLogin()).StatusCode);
        await first.Me();
        var sameSessionTab = new Browser(app);
        sameSessionTab.CopyCookiesFrom(first);
        await sameSessionTab.Me();
        var second = new Browser(app);
        await second.Me();
        Assert.Equal(HttpStatusCode.OK, (await second.KeyLogin()).StatusCode);
        await second.Me();
        var firstSession = first.AuthenticationTicket().Properties.Items[AccountEndpoints.LoginSessionProperty];
        var secondSession = second.AuthenticationTicket().Properties.Items[AccountEndpoints.LoginSessionProperty];
        Assert.True(firstSession is not null && firstSession != secondSession, "Independent logins must have distinct protected session properties.");
        Assert.True(sameSessionTab.AuthenticationTicket().Properties.Items[AccountEndpoints.LoginSessionProperty] == firstSession,
            "Tabs with the shared cookie must retain one login session.");
        var token = await app.HostCredentials(first);
        using var host = await app.HostSocket(token.GetProperty("deviceToken").GetString()!);
        var deviceId = token.GetProperty("deviceId").GetString()!;
        async Task<string> Connect(Browser browser)
        {
            var response = await browser.Post("/api/connections", new { deviceId });
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("connectionId").GetString()!;
        }
        var firstId = await Connect(first);
        var crossSession = await Assert.ThrowsAsync<InvalidOperationException>(() => app.BrowserSocket(second, firstId));
        Assert.Contains("404", crossSession.Message);
        using var firstSocket = await app.BrowserSocket(first, firstId);
        Assert.Equal(firstId, (await Receive(host)).GetProperty("connectionId").GetString());
        var tabId = await Connect(sameSessionTab);
        using var tabSocket = await app.BrowserSocket(sameSessionTab, tabId);
        Assert.Equal(tabId, (await Receive(host)).GetProperty("connectionId").GetString());
        var secondId = await Connect(second);
        using var secondSocket = await app.BrowserSocket(second, secondId);
        Assert.Equal(secondId, (await Receive(host)).GetProperty("connectionId").GetString());
        Assert.Equal(HttpStatusCode.NoContent, (await first.Post("/api/account/logout", new { })).StatusCode);
        var closed = new HashSet<string>();
        for (var i = 0; i < 2; i++)
        {
            var message = await Receive(host);
            Assert.Equal("close", message.GetProperty("type").GetString());
            closed.Add(message.GetProperty("connectionId").GetString()!);
        }
        Assert.True(closed.SetEquals([firstId, tabId]), "Logout must close exactly this browser session's workspaces.");
        await AssertSocketClosed(firstSocket);
        await AssertSocketClosed(tabSocket);
        Assert.True((await second.Me()).GetProperty("authenticated").GetBoolean());
        await Send(secondSocket, new { type = "candidate", candidate = "candidate:second-browser-still-live", sdpMid = "0", sdpMLineIndex = 0 });
        var forwarded = await Receive(host);
        Assert.Equal(secondId, forwarded.GetProperty("connectionId").GetString());
        Assert.Equal("candidate:second-browser-still-live", forwarded.GetProperty("candidate").GetString());
        Assert.Equal(HttpStatusCode.NoContent, (await second.Post("/api/account/logout", new { })).StatusCode);
        var secondClose = await Receive(host);
        Assert.Equal("close", secondClose.GetProperty("type").GetString());
        Assert.Equal(secondId, secondClose.GetProperty("connectionId").GetString());
        await AssertSocketClosed(secondSocket);
    }

    [Fact]
    public async Task SecurityStampValidationKeepsFiniteTicketAndMissingSessionPropertyRequiresLogin()
    {
        await using var app = await TestApp.StartAsync(validateStampOnEveryRequest: true);
        var owner = new Browser(app);
        await owner.Me();
        Assert.Equal(HttpStatusCode.OK, (await owner.RegisterAndLogin()).StatusCode);
        var originalCookie = owner.AuthenticationCookie;
        var originalSession = owner.AuthenticationTicket().Properties.Items[AccountEndpoints.LoginSessionProperty];
        await owner.Me();
        Assert.True(owner.AuthenticationCookie == originalCookie, "Security-stamp validation must not renew finite family membership.");
        Assert.True(owner.AuthenticationTicket().Properties.Items[AccountEndpoints.LoginSessionProperty] == originalSession,
            "The Identity principal refresh must retain the protected session property.");
        var token = await app.HostCredentials(owner);
        using var host = await app.HostSocket(token.GetProperty("deviceToken").GetString()!);
        var deviceId = token.GetProperty("deviceId").GetString()!;
        var valid = await owner.Post("/api/connections", new { deviceId });
        var id = (await valid.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("connectionId").GetString()!;
        owner.RemoveLoginSessionProperty();
        await owner.Me();
        var missing = await owner.Post("/api/connections", new { deviceId });
        Assert.Equal(HttpStatusCode.Unauthorized, missing.StatusCode);
        var handshake = await Assert.ThrowsAsync<InvalidOperationException>(() => app.BrowserSocket(owner, id));
        Assert.Contains("401", handshake.Message);
    }

    [Fact]
    public async Task RevokedCookieCannotReopenConnectionsAfterBrokerAndServerRestartButAnotherLoginCan()
    {
        await using var initial = await TestApp.StartAsync();
        var owner = new Browser(initial);
        await owner.Me();
        await owner.RegisterAndLogin();
        await owner.Me();
        var originalTicket = owner.AuthenticationTicket();
        var originalSession = originalTicket.Properties.Items[AccountEndpoints.LoginSessionProperty]!;
        var original = new Browser(initial);
        original.CopyCookiesFrom(owner);
        var other = new Browser(initial);
        await other.Me();
        Assert.Equal(HttpStatusCode.OK, (await other.KeyLogin()).StatusCode);
        await other.Me();
        var token = await initial.HostCredentials(owner);
        var deviceId = token.GetProperty("deviceId").GetString()!;
        Assert.Equal(HttpStatusCode.NoContent, (await owner.Post("/api/account/logout", new { })).StatusCode);
        using (var scope = initial.App.Services.CreateScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ConnectUser>>();
            var user = (await users.Users.SingleAsync())!;
            var marker = await users.GetAuthenticationTokenAsync(user, KeySessions.FamilyRevocationProvider,
                originalTicket.Properties.Items[KeySessions.FamilyProperty]!);
            Assert.True(long.TryParse(marker, out _), "Logout must be stored durably in the standard Identity token store.");
        }
        var firstReplay = new Browser(initial);
        firstReplay.CopyCookiesFrom(original);
        Assert.False((await firstReplay.Me()).GetProperty("authenticated").GetBoolean());
        Assert.Equal(HttpStatusCode.Unauthorized, (await firstReplay.Post("/api/connections", new { deviceId })).StatusCode);
        await using var restarted = await initial.RestartAsync();
        var replay = new Browser(restarted);
        replay.CopyCookiesFrom(original);
        Assert.False((await replay.Me()).GetProperty("authenticated").GetBoolean());
        Assert.Equal(HttpStatusCode.Unauthorized, (await replay.Post("/api/connections", new { deviceId })).StatusCode);
        var preserved = new Browser(restarted);
        preserved.CopyCookiesFrom(other);
        Assert.True((await preserved.Me()).GetProperty("authenticated").GetBoolean());
        using var host = await restarted.HostSocket(token.GetProperty("deviceToken").GetString()!);
        Assert.Equal(HttpStatusCode.OK, (await preserved.Post("/api/connections", new { deviceId })).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await replay.KeyLogin()).StatusCode);
        await replay.Me();
        Assert.True(replay.AuthenticationTicket().Properties.Items[AccountEndpoints.LoginSessionProperty] != originalSession,
            "A new login must use a fresh session property instead of reusing a revoked one.");
        Assert.Equal(HttpStatusCode.OK, (await replay.Post("/api/connections", new { deviceId })).StatusCode);
    }

    [Fact]
    public async Task LogoutWithOlderTicketRevokesLongerCookieCopiesOfTheSameFiniteMembership()
    {
        var lifetime = TimeSpan.FromSeconds(12);
        await using var app = await TestApp.StartAsync(cookieLifetime: lifetime);
        var renewed = new Browser(app);
        await renewed.Me();
        await renewed.RegisterAndLogin();
        await renewed.Me();
        var token = await app.HostCredentials(renewed);
        var deviceId = token.GetProperty("deviceId").GetString()!;
        using var host = await app.HostSocket(token.GetProperty("deviceToken").GetString()!);

        var longerTicket = renewed.AuthenticationTicket();
        var oldExpiry = DateTimeOffset.UtcNow.AddSeconds(3);
        renewed.SetTicketTimes(oldExpiry - lifetime, oldExpiry);
        oldExpiry = renewed.AuthenticationTicket().Properties.ExpiresUtc!.Value;
        var oldCookie = renewed.AuthenticationCookie;
        var session = renewed.AuthenticationTicket().Properties.Items[AccountEndpoints.LoginSessionProperty]!;
        var staleLogout = new Browser(app);
        staleLogout.CopyCookiesFrom(renewed, includeCsrf: true);
        renewed.ReplaceTicket(longerTicket);

        Assert.True((await renewed.Me()).GetProperty("authenticated").GetBoolean());
        var renewedTicket = renewed.AuthenticationTicket();
        Assert.True(renewed.AuthenticationCookie != oldCookie, "The replay fixture must retain a longer protected ticket for the same membership.");
        Assert.True(renewedTicket.Properties.ExpiresUtc > oldExpiry, "The renewed ticket must outlive the older logout ticket.");
        Assert.True(renewedTicket.Properties.Items[AccountEndpoints.LoginSessionProperty] == session,
            "Standard sliding renewal must retain the same protected login session.");
        var beforeLogout = DateTimeOffset.UtcNow;
        Assert.Equal(HttpStatusCode.NoContent, (await staleLogout.Post("/api/account/logout", new { })).StatusCode);

        // Cross the older ticket's expiry while retaining the genuinely renewed cookie.
        var remaining = oldExpiry - DateTimeOffset.UtcNow + TimeSpan.FromMilliseconds(150);
        if (remaining > TimeSpan.Zero) await Task.Delay(remaining);
        Assert.True(renewedTicket.Properties.ExpiresUtc > DateTimeOffset.UtcNow, "The renewed ticket must still be unexpired during replay.");
        Assert.False((await renewed.Me()).GetProperty("authenticated").GetBoolean());
        Assert.Equal(HttpStatusCode.Unauthorized, (await renewed.Post("/api/connections", new { deviceId })).StatusCode);

        using var scope = app.App.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ConnectUser>>();
        var user = (await users.Users.SingleAsync())!;
        var marker = await users.GetAuthenticationTokenAsync(user, KeySessions.FamilyRevocationProvider,
            longerTicket.Properties.Items[KeySessions.FamilyProperty]!);
        Assert.True(long.TryParse(marker, out var expiry) && expiry >= (beforeLogout + lifetime).ToUnixTimeSeconds(),
            "The durable logout marker must cover a full configured cookie lifetime after logout.");
    }

    [Fact]
    public async Task BrowserConnectionEndsAtItsCookieTicketExpiry()
    {
        await using var app = await TestApp.StartAsync();
        var owner = new Browser(app);
        await owner.Me();
        await owner.RegisterAndLogin();
        await owner.Me();
        var token = await app.HostCredentials(owner);
        using var host = await app.HostSocket(token.GetProperty("deviceToken").GetString()!);
        owner.SetTicketExpiry(DateTimeOffset.UtcNow.AddSeconds(2));
        var response = await owner.Post("/api/connections", new { deviceId = token.GetProperty("deviceId").GetString() });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var id = (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("connectionId").GetString()!;
        using var socket = await app.BrowserSocket(owner, id);
        Assert.Equal("connect", (await Receive(host)).GetProperty("type").GetString());
        var closed = await Receive(host);
        Assert.Equal("close", closed.GetProperty("type").GetString());
        Assert.Equal(id, closed.GetProperty("connectionId").GetString());
        await AssertSocketClosed(socket);
    }

    [Fact]
    public async Task RepeatedFreshKeyProofReusesLiveSidAndRetainsPreviousCookieAndPeer()
    {
        await using var app = await TestApp.StartAsync();
        var first = new Browser(app);
        await first.Me();
        await first.RegisterAndLogin();
        await first.Me();
        var previous = new Browser(app);
        previous.CopyCookiesFrom(first);
        var previousSession = first.AuthenticationTicket().Properties.Items[AccountEndpoints.LoginSessionProperty];
        var other = new Browser(app);
        await other.Me();
        await other.KeyLogin();
        await other.Me();
        var token = await app.HostCredentials(first);
        var deviceId = token.GetProperty("deviceId").GetString()!;
        using var host = await app.HostSocket(token.GetProperty("deviceToken").GetString()!);
        var firstResponse = await first.Post("/api/connections", new { deviceId });
        var firstId = (await firstResponse.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("connectionId").GetString()!;
        using var firstSocket = await app.BrowserSocket(first, firstId);
        await Receive(host);
        var otherResponse = await other.Post("/api/connections", new { deviceId });
        var otherId = (await otherResponse.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("connectionId").GetString()!;
        using var otherSocket = await app.BrowserSocket(other, otherId);
        await Receive(host);
        Assert.Equal(HttpStatusCode.OK, (await first.KeyLogin()).StatusCode);
        Assert.True(first.AuthenticationTicket().Properties.Items[AccountEndpoints.LoginSessionProperty] == previousSession,
            "A fresh proof should reuse this device's existing live membership.");
        await Send(firstSocket, new { type = "candidate", candidate = "candidate:previous-session-live", sdpMid = "0", sdpMLineIndex = 0 });
        Assert.Equal(firstId, (await Receive(host)).GetProperty("connectionId").GetString());
        Assert.True((await previous.Me()).GetProperty("authenticated").GetBoolean());
        Assert.Equal((await other.Me()).GetProperty("id").GetString(), (await first.Me()).GetProperty("id").GetString());
        Assert.True((await other.Me()).GetProperty("authenticated").GetBoolean());
        await Send(otherSocket, new { type = "candidate", candidate = "candidate:other-browser-live", sdpMid = "0", sdpMLineIndex = 0 });
        Assert.Equal(otherId, (await Receive(host)).GetProperty("connectionId").GetString());
    }

    private static async Task AssertSocketClosed(WebSocket socket)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        try
        {
            var response = await socket.ReceiveAsync(new byte[1024], timeout.Token);
            Assert.Equal(WebSocketMessageType.Close, response.MessageType);
        }
        catch (Exception ex) when (ex is WebSocketException or IOException or ObjectDisposedException) { }
    }

    [Fact]
    public async Task ReplacementDeviceSocketCanUseAllItsSlotsAndOldReservationsCannotAttach()
    {
        await using var app = await TestApp.StartAsync();
        var owner = new Browser(app);
        await owner.Me();
        await owner.RegisterAndLogin();
        await owner.Me();
        var credentials = await app.HostCredentials(owner);
        var deviceId = credentials.GetProperty("deviceId").GetString();
        var token = credentials.GetProperty("deviceToken").GetString()!;
        var offline = await owner.Post("/api/connections", new { deviceId });
        Assert.Equal(HttpStatusCode.Conflict, offline.StatusCode);
        Assert.Equal("device_offline", (await offline.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
        using var former = await app.HostSocket(token);
        string oldReservation = "";
        for (var i = 0; i < 8; i++)
        {
            var old = await owner.Post("/api/connections", new { deviceId });
            Assert.Equal(HttpStatusCode.OK, old.StatusCode);
            oldReservation = (await old.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("connectionId").GetString()!;
        }
        var limited = await owner.Post("/api/connections", new { deviceId });
        Assert.Equal(HttpStatusCode.Conflict, limited.StatusCode);
        Assert.Equal("connection_pending_limit", (await limited.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
        using var replacement = await app.HostSocket(token);
        var fresh = await owner.Post("/api/connections", new { deviceId });
        Assert.Equal(HttpStatusCode.OK, fresh.StatusCode);
        var id = (await fresh.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("connectionId").GetString()!;
        using var browser = await app.BrowserSocket(owner, id);
        Assert.Equal(id, (await Receive(replacement)).GetProperty("connectionId").GetString());
        await Assert.ThrowsAsync<InvalidOperationException>(() => app.BrowserSocket(owner, oldReservation));
    }

    [Fact]
    public async Task AbandonedReservationsAndSameTabRetriesDoNotExhaustActiveConnections()
    {
        await using var app = await TestApp.StartAsync();
        var owner = new Browser(app);
        await owner.Me();
        await owner.RegisterAndLogin();
        await owner.Me();
        var credentials = await app.HostCredentials(owner);
        var deviceId = credentials.GetProperty("deviceId").GetString();
        using var host = await app.HostSocket(credentials.GetProperty("deviceToken").GetString()!);
        var tabs = new List<WebSocket>();
        async Task<string> Allocate(Guid? instance)
        {
            var response = await owner.Post("/api/connections", new { deviceId, browserInstance = instance });
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("connectionId").GetString()!;
        }

        for (var i = 0; i < 4; i++) await Allocate(null);
        var tab = Guid.NewGuid();
        var first = await Allocate(tab);
        for (var i = 0; i < 6; i++) Assert.Equal(first, await Allocate(tab));
        try
        {
            tabs.Add(await app.BrowserSocket(owner, first));
            Assert.Equal(first, (await Receive(host)).GetProperty("connectionId").GetString());
            for (var i = 0; i < 7; i++)
            {
                var id = await Allocate(Guid.NewGuid());
                tabs.Add(await app.BrowserSocket(owner, id));
                Assert.Equal(id, (await Receive(host)).GetProperty("connectionId").GetString());
            }
            var full = await owner.Post("/api/connections", new { deviceId, browserInstance = Guid.NewGuid() });
            Assert.Equal(HttpStatusCode.Conflict, full.StatusCode);
            Assert.Equal("connection_device_limit", (await full.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());

            var replacement = await Allocate(tab);
            Assert.NotEqual(first, replacement);
            var closed = await Receive(host);
            Assert.Equal("close", closed.GetProperty("type").GetString());
            Assert.Equal(first, closed.GetProperty("connectionId").GetString());
            tabs.Add(await app.BrowserSocket(owner, replacement));
            Assert.Equal(replacement, (await Receive(host)).GetProperty("connectionId").GetString());
            var stillFull = await owner.Post("/api/connections", new { deviceId, browserInstance = Guid.NewGuid() });
            Assert.Equal(HttpStatusCode.Conflict, stillFull.StatusCode);
        }
        finally { foreach (var socket in tabs) socket.Dispose(); }
    }

    [Fact]
    public async Task SignalingRoutesOnlyAuthorizedSdpAndCandidatesAndNeverApplicationPayloads()
    {
        await using var app = await TestApp.StartAsync();
        var owner = new Browser(app);
        await owner.Me();
        await owner.RegisterAndLogin();
        await owner.Me();
        var token = await app.HostCredentials(owner);
        using var host = await app.HostSocket(token.GetProperty("deviceToken").GetString()!);
        var connectionResponse = await owner.Post("/api/connections", new { deviceId = token.GetProperty("deviceId").GetString(), relayOnly = false });
        Assert.Equal(HttpStatusCode.OK, connectionResponse.StatusCode);
        var connection = await connectionResponse.Content.ReadFromJsonAsync<JsonElement>();
        var id = connection.GetProperty("connectionId").GetString()!;
        var wrongOriginHandshake = await Assert.ThrowsAsync<InvalidOperationException>(() => app.BrowserSocket(owner, id, "https://workspace.connect.test"));
        Assert.Contains("403", wrongOriginHandshake.Message);
        using var browser = await app.BrowserSocket(owner, id);
        var connect = await Receive(host);
        Assert.Equal("connect", connect.GetProperty("type").GetString());
        Assert.Equal(id, connect.GetProperty("connectionId").GetString());
        var turn = connect.GetProperty("iceServers")[1];
        var username = turn.GetProperty("username").GetString()!;
        var expected = Convert.ToBase64String(HMACSHA1.HashData(Encoding.UTF8.GetBytes(TestApp.TurnSecret), Encoding.UTF8.GetBytes(username)));
        Assert.Equal(expected, turn.GetProperty("credential").GetString());
        await Send(browser, new { type = "offer", sdp = "v=0\r\na=fingerprint:sha-256 TEST\r\n", data = "MUST NOT RELAY" });
        var offer = await Receive(host);
        Assert.Equal(id, offer.GetProperty("connectionId").GetString());
        Assert.False(offer.TryGetProperty("data", out _));
        await Send(host, new { type = "answer", connectionId = id, sdp = "v=0\r\na=fingerprint:sha-256 TEST2\r\n" });
        var answer = await Receive(browser);
        Assert.Equal("answer", answer.GetProperty("type").GetString());
        Assert.False(answer.TryGetProperty("connectionId", out _));
        await Send(browser, new { type = "candidate", candidate = "candidate:test", sdpMid = "0", sdpMLineIndex = 0 });
        Assert.Equal("candidate:test", (await Receive(host)).GetProperty("candidate").GetString());
        await Send(browser, new { type = "data", data = "MUST NOT RELAY" });
        Assert.Equal("close", (await Receive(host)).GetProperty("type").GetString());
        await Assert.ThrowsAnyAsync<Exception>(() => Receive(browser));
    }

    [Theory]
    [InlineData("failed")]
    [InlineData("closed")]
    [InlineData("authentication-timeout")]
    public async Task HostTransportFailuresReachBrowsersAsErrorsIncludingOlderPortalClients(string state)
    {
        await using var app = await TestApp.StartAsync();
        var owner = new Browser(app);
        await owner.Me();
        await owner.RegisterAndLogin();
        await owner.Me();
        var token = await app.HostCredentials(owner);
        using var host = await app.HostSocket(token.GetProperty("deviceToken").GetString()!);
        var response = await owner.Post("/api/connections", new { deviceId = token.GetProperty("deviceId").GetString(), relayOnly = false });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var connection = await response.Content.ReadFromJsonAsync<JsonElement>();
        var id = connection.GetProperty("connectionId").GetString()!;
        using var browser = await app.BrowserSocket(owner, id);
        await Receive(host);
        await Send(host, new { type = "state", connectionId = id, state, message = "PRIVATE HOST EXCEPTION" });
        var failure = await Receive(browser);
        Assert.Equal("error", failure.GetProperty("type").GetString());
        Assert.False(string.IsNullOrWhiteSpace(failure.GetProperty("message").GetString()));
        Assert.DoesNotContain("PRIVATE HOST EXCEPTION", failure.GetRawText());
        // The failed browser stays open from the client's perspective. Eight unrelated tabs can still attach.
        var replacements = new List<WebSocket>();
        try
        {
            for (var i = 0; i < 8; i++)
            {
                var next = await owner.Post("/api/connections", new { deviceId = token.GetProperty("deviceId").GetString() });
                Assert.Equal(HttpStatusCode.OK, next.StatusCode);
                var nextId = (await next.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("connectionId").GetString()!;
                replacements.Add(await app.BrowserSocket(owner, nextId));
                Assert.Equal(nextId, (await Receive(host)).GetProperty("connectionId").GetString());
            }
            var full = await owner.Post("/api/connections", new { deviceId = token.GetProperty("deviceId").GetString() });
            Assert.Equal(HttpStatusCode.Conflict, full.StatusCode);
        }
        finally { foreach (var socket in replacements) socket.Dispose(); }
    }

    private static async Task Send(WebSocket socket, object message)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await socket.SendAsync(JsonSerializer.SerializeToUtf8Bytes(message), WebSocketMessageType.Text, true, timeout.Token);
    }

    private static async Task<JsonElement> Receive(WebSocket socket)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var buffer = new byte[200 * 1024];
        var result = await socket.ReceiveAsync(buffer, timeout.Token);
        if (result.MessageType == WebSocketMessageType.Close) throw new WebSocketException("Socket closed.");
        Assert.True(result.EndOfMessage);
        return JsonSerializer.Deserialize<JsonElement>(buffer.AsSpan(0, result.Count));
    }

    [Fact]
    public async Task DirectOnlyOmitsTurnServersAndReplacesPendingReservationOnFallback()
    {
        await using var app = await TestApp.StartAsync();
        var browser = new Browser(app);
        await browser.Me();
        Assert.Equal(HttpStatusCode.OK, (await browser.RegisterAndLogin()).StatusCode);
        await browser.Me();
        var token = await app.HostCredentials(browser);
        using var host = await app.HostSocket(token.GetProperty("deviceToken").GetString()!);
        var deviceId = token.GetProperty("deviceId").GetString()!;
        var instance = Guid.NewGuid();

        var invalid = await browser.Post("/api/connections", new { deviceId, relayOnly = true, directOnly = true, browserInstance = instance });
        Assert.Equal(HttpStatusCode.Conflict, invalid.StatusCode);
        Assert.Equal("invalid_transport_mode", (await invalid.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());

        var directResponse = await browser.Post("/api/connections", new { deviceId, relayOnly = false, directOnly = true, browserInstance = instance });
        Assert.Equal(HttpStatusCode.OK, directResponse.StatusCode);
        var direct = await directResponse.Content.ReadFromJsonAsync<JsonElement>();
        var directId = direct.GetProperty("connectionId").GetString()!;
        var directServers = direct.GetProperty("iceServers").EnumerateArray().ToArray();
        Assert.Single(directServers);
        Assert.Contains("stun:", directServers[0].GetProperty("urls")[0].GetString());
        Assert.True(!directServers[0].TryGetProperty("username", out var u) || u.ValueKind == JsonValueKind.Null);

        // Switching the same browserInstance from directOnly to TURN fallback creates a new reservation with TURN.
        var fallbackResponse = await browser.Post("/api/connections", new { deviceId, relayOnly = false, directOnly = false, browserInstance = instance });
        Assert.Equal(HttpStatusCode.OK, fallbackResponse.StatusCode);
        var fallback = await fallbackResponse.Content.ReadFromJsonAsync<JsonElement>();
        var fallbackId = fallback.GetProperty("connectionId").GetString()!;
        Assert.NotEqual(directId, fallbackId);
        var fallbackServers = fallback.GetProperty("iceServers").EnumerateArray().ToArray();
        Assert.Equal(2, fallbackServers.Length);
        Assert.Contains(fallbackServers, s => s.TryGetProperty("username", out var user) && user.ValueKind == JsonValueKind.String);

        using var socket = await app.BrowserSocket(browser, fallbackId);
        var connect = await Receive(host);
        Assert.Equal("connect", connect.GetProperty("type").GetString());
        Assert.Equal(fallbackId, connect.GetProperty("connectionId").GetString());
        Assert.Equal(2, connect.GetProperty("iceServers").GetArrayLength());

        var telemetry = await browser.Post("/api/telemetry/ice", new { bias = "direct-first", mode = "direct-only", outcome = "direct-fallback" });
        Assert.Equal(HttpStatusCode.NoContent, telemetry.StatusCode);
        var telemetryList = await browser.Get("/api/telemetry/ice");
        Assert.Equal(HttpStatusCode.OK, telemetryList.StatusCode);
        var entries = (await telemetryList.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("entries");
        Assert.Equal(1, entries.GetArrayLength());
        Assert.Equal("direct-fallback", entries[0].GetProperty("payload").GetProperty("outcome").GetString());
    }

    [Fact]
    public async Task TurnCredentialsExpireWithinThirtyMinutesAndIceTelemetryIsBounded()
    {
        await using var app = await TestApp.StartAsync();
        var browser = new Browser(app);
        await browser.Me();
        Assert.Equal(HttpStatusCode.OK, (await browser.RegisterAndLogin()).StatusCode);
        await browser.Me();
        var token = await app.HostCredentials(browser);
        using var host = await app.HostSocket(token.GetProperty("deviceToken").GetString()!);
        var deviceId = token.GetProperty("deviceId").GetString()!;

        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var response = await browser.Post("/api/connections", new { deviceId, relayOnly = false, directOnly = false });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var connection = await response.Content.ReadFromJsonAsync<JsonElement>();
        var turn = connection.GetProperty("iceServers").EnumerateArray().Single(s => s.TryGetProperty("username", out var u) && u.ValueKind == JsonValueKind.String);
        var expiry = long.Parse(turn.GetProperty("username").GetString()!.Split(':')[0], System.Globalization.CultureInfo.InvariantCulture);
        Assert.InRange(expiry - now, 1700, 1860);

        var store = app.App.Services.GetRequiredService<Connect.Server.Signaling.IceTelemetryStore>();
        for (var i = 0; i < 260; i++) store.Add($"owner-{i}", $"{{\"index\":{i}}}");
        Assert.Empty(store.List("owner-0"));
        Assert.Empty(store.List("owner-3"));
        Assert.Single(store.List("owner-4"));
        Assert.Single(store.List("owner-259"));
    }

    [Fact]
    public async Task StaticPortalAssetsSupportHttpsResponseCompressionAndWsDeviceEnforcesRateLimit()
    {
        var webRoot = Path.GetFullPath("../../../../../src/Connect.Server/wwwroot", AppContext.BaseDirectory);
        await using var app = await TestApp.StartAsync(webRoot: webRoot);
        using var compressedReq = new HttpRequestMessage(HttpMethod.Get, "/__connect/app.js");
        compressedReq.Headers.AcceptEncoding.ParseAdd("br, gzip");
        using var compressedRes = await app.Client.SendAsync(compressedReq);
        Assert.Equal(HttpStatusCode.OK, compressedRes.StatusCode);
        Assert.Contains(compressedRes.Content.Headers.ContentEncoding, enc => enc is "br" or "gzip");

        var hitLimit = false;
        for (var i = 0; i < 65; i++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, "/ws/device");
            req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", new string('x', 64));
            using var res = await app.Client.SendAsync(req);
            if (res.StatusCode == HttpStatusCode.TooManyRequests) { hitLimit = true; break; }
            Assert.Contains(res.StatusCode, new[] { HttpStatusCode.BadRequest, HttpStatusCode.Unauthorized });
        }
        Assert.True(hitLimit, "/ws/device must enforce its dedicated WebSocket rate limit.");
    }

    private sealed class TestApp(WebApplication app, string data) : IAsyncDisposable
    {
        private bool _stopped;
        private bool _ownsData = true;
        private bool _ownsKeys = true;
        public TestKeys Keys { get; private set; } = new();
        public TestClock Clock { get; private init; } = new();
        private IReadOnlyDictionary<string, string?>? OriginSettings { get; init; }
        public const string Origin = "https://connect.test";
        public const string TurnSecret = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        public WebApplication App { get; } = app;
        public string DataDirectory => data;
        public HttpClient Client { get; } = app.GetTestClient();

        public static async Task<TestApp> StartAsync(bool validateStampOnEveryRequest = false, string? existingData = null,
            TimeSpan? cookieLifetime = null, string? webRoot = null, IReadOnlyDictionary<string, string?>? originSettings = null)
        {
            var data = existingData ?? Path.Combine(Path.GetTempPath(), "tlbx-connect-tests", Guid.NewGuid().ToString("N"));
            var clock = new TestClock();
            var app = await ConnectApplication.BuildAsync([], builder =>
            {
                builder.Environment.EnvironmentName = "Testing";
                if (webRoot is not null)
                {
                    builder.Environment.WebRootPath = webRoot;
                    builder.Environment.WebRootFileProvider = new PhysicalFileProvider(webRoot);
                }
                builder.WebHost.UseTestServer();
                builder.Logging.ClearProviders();
                builder.Services.AddSingleton<TimeProvider>(clock);
                if (validateStampOnEveryRequest)
                    builder.Services.PostConfigure<SecurityStampValidatorOptions>(options => options.ValidationInterval = TimeSpan.Zero);
                if (cookieLifetime is { } lifetime)
                    builder.Services.PostConfigure<CookieAuthenticationOptions>(IdentityConstants.ApplicationScheme,
                        options => options.ExpireTimeSpan = lifetime);
                builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Connect:PublicOrigin"] = Origin,
                    ["Connect:WorkspaceOrigin"] = "https://workspace.connect.test",
                    ["Connect:PreviewOrigin"] = "https://preview.connect.test",
                    ["Connect:DataDirectory"] = data,
                    ["Connect:TurnSecret"] = TurnSecret,
                    ["Connect:StunUrls:0"] = "stun:connect.test:3478",
                    ["Connect:TurnUrls:0"] = "turn:connect.test:3478?transport=udp",
                });
                if (originSettings is not null) builder.Configuration.AddInMemoryCollection(originSettings);
            });
            await app.StartAsync();
            var result = new TestApp(app, data) { Clock = clock, OriginSettings = originSettings };
            result.Client.BaseAddress = new Uri(Origin);
            return result;
        }

        public async Task<HttpResponseMessage> RegisterDevice(TestKeys? keys = null)
        {
            keys ??= Keys;
            return await Client.PostAsJsonAsync("/api/v2/devices", keys.Registration());
        }
        public Task<JsonElement> HostCredentials(Browser browser) => HostCredentials(Keys);
        public Task<JsonElement> HostCredentials(TestKeys keys) =>
            Task.FromResult(JsonSerializer.SerializeToElement(new { deviceId = keys.Id, deviceToken = keys.HostToken }));

        public async Task<WebSocket> HostSocket(string token, string origin = Origin)
        {
            var client = App.GetTestServer().CreateWebSocketClient();
            client.ConfigureRequest = request => request.Headers.Authorization = "Bearer " + token;
            return await client.ConnectAsync(new Uri(origin.Replace("https://", "wss://", StringComparison.Ordinal) + "/ws/device"), CancellationToken.None);
        }

        public async Task<WebSocket> BrowserSocket(Browser browser, string id, string? origin = null)
        {
            var client = App.GetTestServer().CreateWebSocketClient();
            client.ConfigureRequest = request => { request.Headers.Cookie = browser.Cookies; request.Headers.Origin = origin ?? browser.Origin; };
            return await client.ConnectAsync(new Uri(browser.Origin.Replace("https://", "wss://", StringComparison.Ordinal) + "/ws/browser/" + id), CancellationToken.None);
        }

        public async Task<TestApp> RestartAsync(IReadOnlyDictionary<string, string?>? originSettings = null)
        {
            await StopAppAsync();
            var replacement = await StartAsync(existingData: data, originSettings: originSettings ?? OriginSettings);
            replacement.Keys.Dispose();
            replacement.Keys = Keys;
            _ownsKeys = false;
            _ownsData = false;
            return replacement;
        }

        private async Task StopAppAsync()
        {
            if (_stopped) return;
            _stopped = true;
            Client.Dispose();
            await App.StopAsync();
            await App.DisposeAsync();
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        }

        public async ValueTask DisposeAsync()
        {
            await StopAppAsync();
            if (_ownsKeys) Keys.Dispose();
            if (!_ownsData) return;
            var expectedParent = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "tlbx-connect-tests"));
            if (Path.GetDirectoryName(Path.GetFullPath(data)) != expectedParent) throw new InvalidOperationException("Unsafe test cleanup path.");
            Directory.Delete(data, recursive: true);
        }
    }

    private sealed class Browser(TestApp app, string origin = TestApp.Origin)
    {
        public string Origin => origin;
        private readonly Dictionary<string, string> _cookies = [];
        private string? _csrf;
        public string Cookies => string.Join("; ", _cookies.Select(x => x.Key + "=" + x.Value));
        public string AuthenticationCookie => _cookies["__Host-tlbx-connect"];
        public AuthenticationTicket AuthenticationTicket() => TicketFormat.Unprotect(AuthenticationCookie)
            ?? throw new InvalidOperationException("The fixture login cookie could not be read through standard CookieAuthentication.");
        private ISecureDataFormat<AuthenticationTicket> TicketFormat => app.App.Services.GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>()
            .Get(IdentityConstants.ApplicationScheme).TicketDataFormat;
        public void ReplaceTicket(AuthenticationTicket ticket) => _cookies["__Host-tlbx-connect"] = TicketFormat.Protect(ticket);
        public void CopyCookiesFrom(Browser browser, bool includeCsrf = false)
        {
            foreach (var pair in browser._cookies) _cookies[pair.Key] = pair.Value;
            if (includeCsrf) _csrf = browser._csrf;
        }
        public void RemoveLoginSessionProperty()
        {
            var ticket = AuthenticationTicket();
            ticket.Properties.Items.Remove(AccountEndpoints.LoginSessionProperty);
            _cookies["__Host-tlbx-connect"] = TicketFormat.Protect(ticket);
        }
        public void SetTicketExpiry(DateTimeOffset expires)
        {
            var ticket = AuthenticationTicket();
            ticket.Properties.ExpiresUtc = expires;
            _cookies["__Host-tlbx-connect"] = TicketFormat.Protect(ticket);
        }
        public void SetTicketTimes(DateTimeOffset issued, DateTimeOffset expires)
        {
            var ticket = AuthenticationTicket();
            ticket.Properties.IssuedUtc = issued;
            ticket.Properties.ExpiresUtc = expires;
            _cookies["__Host-tlbx-connect"] = TicketFormat.Protect(ticket);
        }
        public void UseAccount(JsonElement account) => _csrf = account.GetProperty("csrfToken").GetString();
        public async Task<JsonElement> Me()
        {
            var response = await Get("/api/account/me");
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var json = await response.Content.ReadFromJsonAsync<JsonElement>();
            _csrf = json.GetProperty("csrfToken").GetString();
            return json;
        }
        public async Task<HttpResponseMessage> RegisterAndLogin()
        {
            Assert.Equal(HttpStatusCode.OK, (await app.RegisterDevice(app.Keys)).StatusCode);
            return await KeyLogin();
        }
        public async Task<HttpResponseMessage> KeyLogin(TestKeys? keys = null)
        {
            keys ??= app.Keys;
            await Me();
            return await Post("/api/keys/authenticate", new { deviceId = keys.Id, vaultToken = keys.VaultToken });
        }
        public Task<HttpResponseMessage> Get(string path) => Request(HttpMethod.Get, path, null, true, Origin);
        public Task<HttpResponseMessage> Post(string path, object body, bool csrf = true, string? origin = null) => Request(HttpMethod.Post, path, body, csrf, origin ?? Origin);
        public Task<HttpResponseMessage> Delete(string path) => Request(HttpMethod.Delete, path, null, true, Origin);
        private async Task<HttpResponseMessage> Request(HttpMethod method, string path, object? body, bool csrf, string origin)
        {
            using var request = new HttpRequestMessage(method, new Uri(new Uri(Origin), path));
            request.Headers.Add("Origin", origin);
            if (_cookies.Count > 0) request.Headers.Add("Cookie", Cookies);
            if (csrf && _csrf is not null) request.Headers.Add("X-CSRF", _csrf);
            if (body is not null) request.Content = JsonContent.Create(body);
            var response = await app.Client.SendAsync(request);
            if (response.Headers.TryGetValues("Set-Cookie", out var cookies))
                foreach (var cookie in cookies)
                {
                    var pair = cookie.Split(';')[0].Split('=', 2);
                    _cookies[pair[0]] = pair[1];
                }
            return response;
        }
    }
}
