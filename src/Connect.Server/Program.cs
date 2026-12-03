using System.Net;
using System.Threading.RateLimiting;
using Connect.Server;
using Connect.Server.Data;
using Connect.Server.Devices;
using Connect.Server.Security;
using Connect.Server.Signaling;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Identity;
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
        builder.WebHost.ConfigureKestrel(options => options.Limits.MaxRequestBodySize = 32 * 1024);
        var settings = builder.Configuration.GetSection("Connect").Get<ConnectOptions>() ?? new();
        settings.PublicOrigin = ValidateOrigin(settings.PublicOrigin, builder.Environment.IsDevelopment() || builder.Environment.IsEnvironment("Testing"));
        settings.WorkspaceOrigin = ValidateOrigin(settings.WorkspaceOrigin, builder.Environment.IsDevelopment() || builder.Environment.IsEnvironment("Testing"));
        settings.PreviewOrigin = ValidateOrigin(settings.PreviewOrigin, builder.Environment.IsDevelopment() || builder.Environment.IsEnvironment("Testing"));
        var configuredOrigins = new List<string> { settings.PublicOrigin, settings.WorkspaceOrigin, settings.PreviewOrigin };
        if (configuredOrigins.Distinct(StringComparer.OrdinalIgnoreCase).Count() != configuredOrigins.Count
            || configuredOrigins.Select(x => new Uri(x).Authority).Distinct(StringComparer.OrdinalIgnoreCase).Count() != configuredOrigins.Count)
            throw new InvalidOperationException("Connect account, workspace and preview origins and hosts must be pairwise distinct.");
        if (settings.TurnUrls.Length > 0 && settings.TurnSecret.Length < 32)
            throw new InvalidOperationException("A TURN configuration requires a shared secret of at least 32 characters.");
        settings.DataDirectory = Path.GetFullPath(settings.DataDirectory, builder.Environment.ContentRootPath);
        foreach (var (deviceId, slug) in settings.DeviceLinks)
            if (!LinkProtocol.IsDeviceId(deviceId) || !System.Text.RegularExpressions.Regex.IsMatch(slug, "^[a-z0-9][a-z0-9_-]{0,99}$")
                || new[] { "api", "ws", "remote", "p", "__connect" }.Contains(slug, StringComparer.OrdinalIgnoreCase))
                throw new InvalidOperationException("Device links require a valid public device ID and a lowercase URL slug.");
        if (settings.DeviceLinks.Values.Distinct(StringComparer.OrdinalIgnoreCase).Count() != settings.DeviceLinks.Count)
            throw new InvalidOperationException("Device links must be unique.");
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
            options.DeviceLinks = settings.DeviceLinks;
        });
        builder.Services.Configure<ForwardedHeadersOptions>(options =>
        {
            options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
            options.ForwardLimit = 1;
            options.KnownIPNetworks.Clear();
            options.KnownProxies.Clear();
            options.KnownProxies.Add(IPAddress.Loopback);
            options.KnownProxies.Add(IPAddress.IPv6Loopback);
        });
        builder.Services.AddDbContext<ConnectDbContext>(options => options.UseSqlite($"Data Source={Path.Combine(settings.DataDirectory, "link.db")}"));
        builder.Services.AddDataProtection().PersistKeysToFileSystem(new DirectoryInfo(Path.Combine(settings.DataDirectory, "keys"))).SetApplicationName("tlbx.Connect");
        builder.Services.AddIdentity<ConnectUser, IdentityRole>().AddEntityFrameworkStores<ConnectDbContext>();
        builder.Services.ConfigureApplicationCookie(options =>
        {
            options.Cookie.Name = "__Host-tlbx-connect";
            options.Cookie.HttpOnly = true;
            options.Cookie.Path = "/";
            options.Cookie.SameSite = SameSiteMode.Strict;
            options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            options.ExpireTimeSpan = TimeSpan.FromHours(8);
            options.SlidingExpiration = true;
            options.Events.OnRedirectToLogin = context => { context.Response.StatusCode = 401; return Task.CompletedTask; };
            options.Events.OnRedirectToAccessDenied = context => { context.Response.StatusCode = 403; return Task.CompletedTask; };
            options.Events.OnValidatePrincipal = AccountEndpoints.ValidateLoginSessionAsync;
        });
        builder.Services.Configure<SecurityStampValidatorOptions>(options => options.ValidationInterval = TimeSpan.Zero);
        builder.Services.AddAntiforgery(options =>
        {
            options.HeaderName = "X-CSRF";
            options.Cookie.Name = "__Host-tlbx-connect-csrf";
            options.Cookie.HttpOnly = true;
            options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            options.Cookie.SameSite = SameSiteMode.Strict;
        });
        builder.Services.AddAuthorization();
        builder.Services.TryAddSingleton(TimeProvider.System);
        builder.Services.AddSingleton<AuthGates>();
        builder.Services.AddSingleton<IceServerFactory>();
        builder.Services.AddSingleton<IceTelemetryStore>();
        builder.Services.AddSingleton<SignalBroker>();
        builder.Services.AddHostedService(provider => provider.GetRequiredService<SignalBroker>());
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
            AddLimit("login", 15, TimeSpan.FromMinutes(1));
            AddLimit("device", 30, TimeSpan.FromMinutes(1));
            AddLimit("presence", 120, TimeSpan.FromMinutes(1));
            AddLimit("ws", 60, TimeSpan.FromMinutes(1));
            void AddLimit(string name, int permits, TimeSpan window) => options.AddPolicy(name, http => RateLimitPartition.GetFixedWindowLimiter(
                http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new FixedWindowRateLimiterOptions { PermitLimit = permits, Window = window, QueueLimit = 0, AutoReplenishment = true }));
        });

        var app = builder.Build();
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ConnectDbContext>();
            await db.Database.EnsureCreatedAsync();
        }
        app.UseForwardedHeaders();
        if (!app.Environment.IsDevelopment() && !app.Environment.IsEnvironment("Testing")) app.UseHsts();
        app.UseResponseCompression();
        app.Use(async (http, next) =>
        {
            http.Response.Headers.XContentTypeOptions = "nosniff";
            http.Response.Headers["Referrer-Policy"] = "no-referrer";
            var origins = settings.ResolveOrigins(http.Request.Host);
            var localHealth = http.Request.Path == "/api/health" && http.Connection.RemoteIpAddress is { } address && IPAddress.IsLoopback(address);
            if (origins is null && !localHealth) { http.Response.StatusCode = 404; return; }
            // Account pages remain unframeable. Workspace and preview stay within their own trio.
            origins ??= settings.CanonicalOrigins;
            var workspace = origins.IsWorkspace(http.Request.Host);
            var preview = origins.IsPreview(http.Request.Host);
            var frameAncestors = workspace || preview ? "'self' " + origins.PublicOrigin + " " + origins.WorkspaceOrigin : "'none'";
            http.Response.Headers["Permissions-Policy"] = "camera=(), microphone=(self \"" + origins.WorkspaceOrigin + "\"), geolocation=()";
            http.Response.Headers.ContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; worker-src 'self'; object-src 'none'; base-uri 'self'; frame-src 'self' "
                + origins.WorkspaceOrigin + " " + origins.PreviewOrigin + "; frame-ancestors " + frameAncestors;
            if (http.Request.Path.StartsWithSegments("/api") || http.Request.Path.StartsWithSegments("/ws"))
            {
                http.Response.Headers.CacheControl = "no-store";
                if (!localHealth && http.Request.Path != "/api/config" && !origins.IsPublic(http.Request.Host))
                { http.Response.StatusCode = 404; return; }
                if (!localHealth && !http.Request.IsHttps && !app.Environment.IsDevelopment() && !app.Environment.IsEnvironment("Testing"))
                { http.Response.StatusCode = 400; return; }
                if (!localHealth && http.Request.Headers.ContainsKey("Origin")
                    && !(http.Request.Path == "/api/config" ? SecurityPolicy.SameConfiguredOrigin(http.Request, settings) : SecurityPolicy.SameOrigin(http.Request, settings)))
                { http.Response.StatusCode = 403; return; }
            }
            await next();
        });
        app.UseWebSockets(new WebSocketOptions { KeepAliveInterval = TimeSpan.FromSeconds(30), KeepAliveTimeout = TimeSpan.FromSeconds(30) });
        app.Use(async (http, next) =>
        {
            var path = http.Request.Path.Value?.TrimEnd('/');
            if (!HttpMethods.IsPost(http.Request.Method)
                || !string.Equals(path, "/api/v2/vault", StringComparison.OrdinalIgnoreCase))
            { await next(); return; }
            // The vault listing proves possession directly. Even an optional stale cookie must not
            // trigger Identity validation, renewal or sign-out on this read-only probe.
            var cookies = http.Request.Headers.Cookie;
            http.Request.Headers.Remove("Cookie");
            try
            {
                if (!http.Request.HasJsonContentType()) { http.Response.StatusCode = 415; return; }
                await next();
            }
            finally { http.Request.Headers.Cookie = cookies; }
        });
        app.UseAuthentication();
        app.UseAuthorization();
        app.UseRateLimiter();
        app.MapAccountEndpoints();
        app.MapKeyEndpoints();
        app.MapVaultEndpoints();
        app.MapDeviceEndpoints();
        app.MapSignalEndpoints();
        app.MapGet("/api/config", (HttpContext http) =>
        {
            var origins = settings.ResolveOrigins(http.Request.Host);
            return origins is null ? Results.NotFound() : Results.Ok(new
            {
                origins.PublicOrigin, origins.WorkspaceOrigin, origins.PreviewOrigin
            });
        });
        app.MapGet("/api/health", () => Results.Ok(new
        {
            status = "ok",
            version = typeof(Program).Assembly.GetName().Version?.ToString(),
            service = "tlbx-connect"
        }));
        app.UseDefaultFiles();
        var staticFiles = new StaticFileOptions
        {
            OnPrepareResponse = context =>
            {
                context.Context.Response.Headers.CacheControl = "no-cache";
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
