using System.Net;

namespace Connect.Server.Tests;

public sealed partial class BackendTests
{
    [Fact]
    public async Task ShellAndModulesRequireRevalidationIncludingConditionalResponses()
    {
        var webRoot = Path.GetFullPath("../../../../../src/Connect.Server/wwwroot", AppContext.BaseDirectory);
        await using var app = await TestApp.StartAsync(webRoot: webRoot);
        foreach (var path in new[] { "/", "/__connect/start.js", "/__connect/app.js?v=44", "/__connect/keys.js?v=44", "/__connect/link-crypto.js?v=44", "/sw.js", "/manifest.webmanifest" })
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
}
