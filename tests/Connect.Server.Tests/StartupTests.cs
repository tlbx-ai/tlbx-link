using System.Net;

namespace Connect.Server.Tests;

public sealed partial class BackendTests
{
    [Fact]
    public async Task DeepLinkPreparesWorkspaceWithoutFlashingTheOverview()
    {
        var webRoot = Path.GetFullPath("../../../../../src/Connect.Server/wwwroot", AppContext.BaseDirectory);
        await using var app = await TestApp.StartAsync(webRoot: webRoot);
        using var response = await app.Client.GetAsync("/example");
        response.EnsureSuccessStatusCode();
        Assert.Contains("<https://workspace.connect.test>; rel=preconnect", response.Headers.GetValues("Link"));
        var html = await response.Content.ReadAsStringAsync();
        Assert.Contains("""id="overview-view" class="hidden">""", html);
        Assert.Contains("""id="connect-status" role="status"></div>""", html);
        Assert.Contains("""href="">Retry</a>""", html);
        Assert.Contains("""id="btn-cancel-connect" href="/">""", html);
        Assert.Contains("""id="app-version" class="app-version" aria-label="Version">""", html);
        Assert.DoesNotContain("Connecting…", html);
        using var configResponse = await app.Client.GetAsync("/api/config");
        configResponse.EnsureSuccessStatusCode();
        var configJson = await configResponse.Content.ReadAsStringAsync();
        Assert.Contains("\"version\":\"", configJson);
    }

    [Fact]
    public async Task ShellAndV3ModulesRequireRevalidationIncludingConditionalResponses()
    {
        var webRoot = Path.GetFullPath("../../../../../src/Connect.Server/wwwroot", AppContext.BaseDirectory);
        await using var app = await TestApp.StartAsync(webRoot: webRoot);
        foreach (var path in new[] { "/", "/__connect/v3-crypto.js", "/__connect/v3-store.js", "/__connect/v3-security.js", "/__connect/qr.js", "/__connect/v3-bridge.js", "/__connect/v3-superstructure.js", "/__connect/timings.js", "/sw.js", "/manifest.webmanifest" })
        {
            using var response = await app.Client.GetAsync(path);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.True(response.Headers.CacheControl?.NoCache);
            Assert.NotNull(response.Headers.ETag);
            using var conditional = new HttpRequestMessage(HttpMethod.Get, path);
            conditional.Headers.IfNoneMatch.Add(response.Headers.ETag);
            using var unchanged = await app.Client.SendAsync(conditional);
            Assert.Equal(HttpStatusCode.NotModified, unchanged.StatusCode);
            Assert.True(unchanged.Headers.CacheControl?.NoCache);
        }
    }

    [Fact]
    public async Task PortalAssetsDoNotHardcodePublicLinkDomain()
    {
        var webRoot = Path.GetFullPath("../../../../../src/Connect.Server/wwwroot", AppContext.BaseDirectory);
        foreach (var rel in new[] { "index.html", "__connect/v3-superstructure.js", "__connect/bridge.js" })
        {
            var content = await File.ReadAllTextAsync(Path.Combine(webRoot, rel));
            Assert.DoesNotContain("lnk.tlbx.ai", content, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task CustomProxyNetworksAndDisabledGeoIpAreAcceptedAndInvalidCidrFailsStartup()
    {
        await using var app = await TestApp.StartAsync(originSettings: new Dictionary<string, string?>
        {
            ["Connect:EnableGeoIp"] = "false",
            ["Connect:KnownProxies:0"] = "10.0.0.2",
            ["Connect:KnownNetworks:0"] = "172.16.0.0/12",
        });
        using var resp = await app.Client.GetAsync("/api/health");
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await using var _ = await TestApp.StartAsync(originSettings: new Dictionary<string, string?>
            {
                ["Connect:KnownNetworks:0"] = "not-a-cidr",
            });
        });
    }
}
