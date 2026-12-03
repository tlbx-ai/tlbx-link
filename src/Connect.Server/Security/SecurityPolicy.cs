using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.Extensions.Options;

namespace Connect.Server.Security;

public static class SecurityPolicy
{
    public static string Hash(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
    public static string NewToken() => Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();

    public static bool SameOrigin(HttpRequest request, ConnectOptions options) => MatchesOrigin(request, options.PublicOriginFor(request));
    public static bool SameConfiguredOrigin(HttpRequest request, ConnectOptions options) => MatchesOrigin(request, options.OriginFor(request));

    /// <summary>Computers call without a browser Origin; a browser caller must be same-origin.</summary>
    public static bool HostCaller(HttpRequest request, ConnectOptions options) =>
        options.PublicOriginFor(request) is not null && (!request.Headers.ContainsKey("Origin") || SameOrigin(request, options));

    public static string? BearerToken(HttpRequest request)
    {
        var authorization = request.Headers.Authorization.ToString();
        return authorization.StartsWith("Bearer ", StringComparison.Ordinal) && authorization.Length == 71 ? authorization[7..] : null;
    }

    private static bool MatchesOrigin(HttpRequest request, string? expected)
    {
        var origin = request.Headers.Origin.ToString();
        return expected is not null && Uri.TryCreate(origin, UriKind.Absolute, out var supplied)
            && string.Equals(supplied.GetLeftPart(UriPartial.Authority), expected, StringComparison.OrdinalIgnoreCase)
            && string.Equals(request.Scheme, supplied.Scheme, StringComparison.OrdinalIgnoreCase)
            && supplied.UserInfo.Length == 0 && supplied.AbsolutePath == "/"
            && string.IsNullOrEmpty(supplied.Query) && string.IsNullOrEmpty(supplied.Fragment);
    }

    public static RouteHandlerBuilder BrowserMutation(this RouteHandlerBuilder builder) => builder.AddEndpointFilter(async (context, next) =>
    {
        var http = context.HttpContext;
        var options = http.RequestServices.GetRequiredService<IOptions<ConnectOptions>>().Value;
        if (!SameOrigin(http.Request, options)) return Results.Json(new { error = "invalid_origin" }, statusCode: 403);
        try
        {
            await http.RequestServices.GetRequiredService<IAntiforgery>().ValidateRequestAsync(http);
        }
        catch (AntiforgeryValidationException)
        {
            return Results.Json(new { error = "invalid_csrf" }, statusCode: 403);
        }
        return await next(context);
    });
}
