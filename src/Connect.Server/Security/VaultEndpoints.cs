using System.Text.Json.Serialization;
using Connect.Server.Data;
using Connect.Server.Signaling;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Connect.Server.Security;

public static class VaultEndpoints
{
    public static void MapVaultEndpoints(this WebApplication app)
    {
        // Cookie-free listing for the browser overview: encrypted records plus online state.
        // It never signs in, renews a session or opens RTC.
        app.MapPost("/api/v2/vault", async (VaultRequest request, HttpContext http, ConnectDbContext db,
            SignalBroker broker, IOptions<ConnectOptions> options) =>
        {
            if (!SecurityPolicy.SameOrigin(http.Request, options.Value))
                return Results.Json(new { error = "invalid_origin" }, statusCode: 403);
            var vault = LinkProtocol.VaultHash(request.VaultToken);
            if (vault is null) return Results.BadRequest(new { error = "invalid_request" });
            var devices = await db.Devices.AsNoTracking().Where(x => x.VaultHash == vault)
                .OrderBy(x => x.CreatedAt).ThenBy(x => x.Id).Take(LinkProtocol.MaximumDevicesPerVault).ToListAsync();
            return Results.Ok(new
            {
                devices = devices.Select(x => new
                {
                    deviceId = x.Id, record = x.Record, online = broker.IsOnline(x.Id),
                    linkSlug = options.Value.DeviceLinks.GetValueOrDefault(x.Id)
                })
            });
        }).RequireRateLimiting("presence");
    }

    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    public sealed record VaultRequest(string? VaultToken);
}
