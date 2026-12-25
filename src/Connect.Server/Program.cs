using System.Net;
using System.Reflection;
using System.Threading.RateLimiting;
using Connect.Server;
using Connect.Server.Data;
using Connect.Server.Scopes;
using Connect.Server.Security;
using Connect.Server.Signaling;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.ResponseCompression;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection.Extensions;

var app = await ConnectApplication.BuildAsync(args);
await app.RunAsync();

public static class ConnectApplication
{
    public static async Task<WebApplication> BuildAsync(string[] args, Action<WebApplicationBuilder>? configure = null)
    {
        var builder = WebApplication.CreateBuilder(args);
        configure?.Invoke(builder);
        builder.WebHost.ConfigureKestrel(options => options.Limits.MaxRequestBodySize = 64 * 1024);
        var settings = builder.Configuration.GetSection("Connect").Get<ConnectOptions>() ?? new();
        var allowHttp = builder.Environment.IsDevelopment() || builder.Environment.IsEnvironment("Testing");
        settings.PublicOrigin = ValidateOrigin(settings.PublicOrigin, allowHttp);
        settings.WorkspaceOrigin = ValidateOrigin(settings.WorkspaceOrigin, allowHttp);
        settings.PreviewOrigin = ValidateOrigin(settings.PreviewOrigin, allowHttp);
        var configuredOrigins = new List<string> { settings.PublicOrigin, settings.WorkspaceOrigin, settings.PreviewOrigin };
        if (configuredOrigins.Distinct(StringComparer.OrdinalIgnoreCase).Count() != configuredOrigins.Count
            || configuredOrigins.Select(x => new Uri(x).Authority).Distinct(StringComparer.OrdinalIgnoreCase).Count() != configuredOrigins.Count)
            throw new InvalidOperationException("Connect account, workspace and preview origins and hosts must be pairwise distinct.");
        if (settings.TurnUrls.Length > 0 && settings.TurnSecret.Length < 32)
            throw new InvalidOperationException("A TURN configuration requires a shared secret of at least 32 characters.");
        settings.DataDirectory = Path.GetFullPath(settings.DataDirectory, builder.Environment.ContentRootPath);
        Directory.CreateDirectory(settings.DataDirectory);

        builder.Services.Configure<ConnectOptions>(options =>
        {
            options.PublicOrigin = settings.PublicOrigin;
            options.WorkspaceOrigin = settings.WorkspaceOrigin;
            options.PreviewOrigin = settings.PreviewOrigin;
            options.DataDirectory = settings.DataDirectory;
            options.TurnSecret = settings.TurnSecret;
            options.TurnUrls = settings.TurnUrls;
            options.StunUrls = settings.StunUrls;
            options.EnableGeoIp = settings.EnableGeoIp;
            options.KnownProxies = settings.KnownProxies;
            options.KnownNetworks = settings.KnownNetworks;
            options.DeviceLinks = settings.DeviceLinks;
        });
        var parsedProxies = settings.KnownProxies
            .Where(x => !string.IsNullOrWhiteSpace(x))
            .Select(x => IPAddress.TryParse(x.Trim(), out var ip) ? ip : throw new InvalidOperationException($"Invalid Connect:KnownProxies entry '{x}'."))
            .ToArray();
        var parsedNetworks = settings.KnownNetworks
            .Where(x => !string.IsNullOrWhiteSpace(x))
            .Select(x => System.Net.IPNetwork.TryParse(x.Trim(), out var net) ? net : throw new InvalidOperationException($"Invalid Connect:KnownNetworks CIDR entry '{x}'."))
            .ToArray();
        builder.Services.Configure<ForwardedHeadersOptions>(options =>
        {
            options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
            options.ForwardLimit = 1;
            options.KnownIPNetworks.Clear();
            options.KnownProxies.Clear();
            options.KnownProxies.Add(IPAddress.Loopback);
            options.KnownProxies.Add(IPAddress.IPv6Loopback);
            foreach (var proxy in parsedProxies) options.KnownProxies.Add(proxy);
            foreach (var network in parsedNetworks) options.KnownIPNetworks.Add(network);
        });
        builder.Services.AddDbContext<ConnectDbContext>(options => options.UseSqlite($"Data Source={Path.Combine(settings.DataDirectory, "link.db")}"));
        builder.Services.TryAddSingleton(TimeProvider.System);
        builder.Services.AddHttpClient("geoip", client =>
        {
            client.Timeout = TimeSpan.FromSeconds(3);
            client.DefaultRequestHeaders.UserAgent.ParseAdd("tlbx-link/0.5");
        });
        builder.Services.AddSingleton<GeoIpResolver>();
        builder.Services.AddSingleton<AuthGates>();
        builder.Services.AddSingleton<IceServerFactory>();
        builder.Services.AddSingleton<PairingBroker>();
        builder.Services.AddSingleton<ScopeSignalBroker>();
        builder.Services.AddHostedService(provider => provider.GetRequiredService<ScopeSignalBroker>());
        builder.Services.AddResponseCompression(options =>
        {
            options.EnableForHttps = true;
            options.Providers.Add<BrotliCompressionProvider>();
            options.Providers.Add<GzipCompressionProvider>();
            options.MimeTypes = ResponseCompressionDefaults.MimeTypes.Concat(["image/svg+xml", "application/manifest+json"]);
        });
        builder.Services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = 429;
            AddLimit("device", 60, TimeSpan.FromMinutes(1));
            AddLimit("pairing", 40, TimeSpan.FromMinutes(1));
            AddLimit("ws", 120, TimeSpan.FromMinutes(1));
            void AddLimit(string name, int permits, TimeSpan window) => options.AddPolicy(name, http => RateLimitPartition.GetFixedWindowLimiter(
                http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new FixedWindowRateLimiterOptions { PermitLimit = permits, Window = window, QueueLimit = 0, AutoReplenishment = true }));
        });

        var app = builder.Build();
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ConnectDbContext>();
            await db.Database.EnsureCreatedAsync();
            await db.EnsureV3SchemaAsync();
            await db.Database.ExecuteSqlRawAsync("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;");
        }
        app.UseForwardedHeaders();
        app.UseResponseCompression();
        app.Use(async (http, next) =>
        {
            http.Response.Headers.XContentTypeOptions = "nosniff";
            http.Response.Headers["Referrer-Policy"] = "no-referrer";
            var origins = settings.ResolveOrigins(http.Request.Host);
            var localHealth = http.Request.Path == "/api/health" && http.Connection.RemoteIpAddress is { } address && IPAddress.IsLoopback(address);
            if (origins is null && !localHealth) { http.Response.StatusCode = 404; return; }
            origins ??= settings.CanonicalOrigins;
            var workspace = origins.IsWorkspace(http.Request.Host);
            var preview = origins.IsPreview(http.Request.Host);
            var frameAncestors = workspace || preview ? "'self' " + origins.PublicOrigin + " " + origins.WorkspaceOrigin : "'none'";
            http.Response.Headers["Permissions-Policy"] = "camera=(), microphone=(self \"" + origins.WorkspaceOrigin + "\"), geolocation=()";
            http.Response.Headers.ContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' ws: wss:; worker-src 'self'; object-src 'none'; base-uri 'self'; frame-src 'self' "
                + origins.WorkspaceOrigin + " " + origins.PreviewOrigin + "; frame-ancestors " + frameAncestors;
            if (http.Request.Path.StartsWithSegments("/api") || http.Request.Path.StartsWithSegments("/ws"))
            {
                http.Response.Headers.CacheControl = http.Request.Path == "/api/config"
                    ? "public, max-age=300"
                    : "no-store";
                if (!localHealth && http.Request.Path != "/api/config" && !origins.IsPublic(http.Request.Host))
                { http.Response.StatusCode = 404; return; }
                if (!localHealth && !http.Request.IsHttps && !allowHttp)
                { http.Response.StatusCode = 400; return; }
                if (!localHealth && http.Request.Headers.ContainsKey("Origin")
                    && !(http.Request.Path == "/api/config" ? SecurityPolicy.SameConfiguredOrigin(http.Request, settings) : SecurityPolicy.SameOrigin(http.Request, settings)))
                { http.Response.StatusCode = 403; return; }
            }
            await next();
        });
        app.UseWebSockets(new WebSocketOptions { KeepAliveInterval = TimeSpan.FromSeconds(30), KeepAliveTimeout = TimeSpan.FromSeconds(30) });
        app.UseRateLimiter();
        app.MapScopeEndpoints();
        var appVersion = typeof(Program).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion?.Split('+')[0]
            ?? typeof(Program).Assembly.GetName().Version?.ToString(3);
        app.MapGet("/api/config", (HttpContext http) =>
        {
            var origins = settings.ResolveOrigins(http.Request.Host);
            return origins is null ? Results.NotFound() : Results.Ok(new
            {
                origins.PublicOrigin, origins.WorkspaceOrigin, origins.PreviewOrigin, version = appVersion
            });
        });
        app.MapGet("/api/health", () => Results.Ok(new
        {
            status = "ok",
            protocol = "v3",
            version = typeof(Program).Assembly.GetName().Version?.ToString(),
            service = "tlbx-link"
        }));
        app.UseDefaultFiles();
        var staticFiles = new StaticFileOptions
        {
            OnPrepareResponse = context =>
            {
                var hasVersionQuery = context.Context.Request.Query.ContainsKey("v")
                    && context.Context.Request.Path.StartsWithSegments("/__connect");
                context.Context.Response.Headers.CacheControl = hasVersionQuery
                    ? "public, max-age=31536000, immutable"
                    : "no-cache";
                if (context.File.Name == "index.html" && settings.ResolveOrigins(context.Context.Request.Host) is { } origins
                    && origins.IsPublic(context.Context.Request.Host))
                {
                    context.Context.Response.Headers.Link = $"<{origins.WorkspaceOrigin}>; rel=preconnect";
                }
                if (context.File.Name is "sw.js" or "service-worker.js" or "preview-sw.js")
                {
                    context.Context.Response.Headers["Service-Worker-Allowed"] = "/";
                }
            }
        };
        app.UseStaticFiles(staticFiles);
        app.MapFallback("/api/{**path}", () => Results.NotFound());
        app.MapFallback("/ws/{**path}", () => Results.NotFound());
        app.MapFallbackToFile("index.html", staticFiles);
        return app;
    }

    static string ValidateOrigin(string input, bool allowLoopbackHttp)
    {
        if (!Uri.TryCreate(input, UriKind.Absolute, out var uri) || uri.AbsolutePath != "/" || uri.Query.Length != 0
            || uri.Fragment.Length != 0 || uri.UserInfo.Length != 0 || (uri.Scheme != "https" && !(allowLoopbackHttp && uri.Scheme == "http" && uri.IsLoopback)))
            throw new InvalidOperationException("Connect public and workspace origins must be HTTPS origins without paths.");
        return uri.GetLeftPart(UriPartial.Authority);
    }
}

public partial class Program;
