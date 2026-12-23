using System.Net;
using Connect.Server.Data;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Logging;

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
    public async Task HealthEndpointReportsLinkV3()
    {
        await using var app = await TestApp.StartAsync();
        var resp = await app.Client.GetAsync("/api/health");
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var text = await resp.Content.ReadAsStringAsync();
        Assert.Contains("\"protocol\":\"v3\"", text, StringComparison.Ordinal);
    }

    private sealed class TestApp(WebApplication app, string data) : IAsyncDisposable
    {
        public TestClock Clock { get; private init; } = new();
        public const string Origin = "https://connect.test";
        public const string TurnSecret = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        public WebApplication App { get; } = app;
        public string DataDirectory => data;
        public HttpClient Client { get; } = app.GetTestClient();

        public static async Task<TestApp> StartAsync(string? existingData = null, string? webRoot = null, IReadOnlyDictionary<string, string?>? originSettings = null)
        {
            var data = existingData ?? Path.Combine(Path.GetTempPath(), "tlbx-link-tests", Guid.NewGuid().ToString("N"));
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
            var result = new TestApp(app, data) { Clock = clock };
            result.Client.BaseAddress = new Uri(Origin);
            return result;
        }

        public async ValueTask DisposeAsync()
        {
            Client.Dispose();
            await App.StopAsync();
            await App.DisposeAsync();
            try { if (Directory.Exists(DataDirectory)) Directory.Delete(DataDirectory, true); } catch { }
        }
    }

    private sealed class TestClock : TimeProvider
    {
        private DateTimeOffset _now = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now += delta;
    }
}
