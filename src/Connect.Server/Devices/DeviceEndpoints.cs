using System.Security.Claims;
using Connect.Server.Data;
using Connect.Server.Security;
using Connect.Server.Signaling;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Connect.Server.Devices;

public static class DeviceEndpoints
{
    public static void MapDeviceEndpoints(this WebApplication app)
    {
        app.MapGet("/api/devices", async (HttpContext http, ConnectDbContext db, SignalBroker broker, IOptions<ConnectOptions> options) =>
        {
            var owner = http.User.FindFirstValue(ClaimTypes.NameIdentifier)!;
            var devices = await db.Devices.AsNoTracking().Where(x => x.OwnerId == owner).OrderBy(x => x.CreatedAt).ToListAsync();
            return Results.Ok(devices.Select(x => new { x.Id, online = broker.IsOnline(x.Id), createdAt = x.CreatedAt, linkSlug = options.Value.DeviceLinks.GetValueOrDefault(x.Id) }));
        }).RequireAuthorization();

        app.MapDelete("/api/devices/{id}", async (string id, HttpContext http, ConnectDbContext db, SignalBroker broker) =>
        {
            var owner = http.User.FindFirstValue(ClaimTypes.NameIdentifier)!;
            if (await db.Devices.Where(x => x.Id == id && x.OwnerId == owner).ExecuteDeleteAsync() == 0)
                return Results.NotFound();
            await broker.DisconnectDeviceAsync(id);
            return Results.NoContent();
        }).RequireAuthorization().BrowserMutation();
    }

}
