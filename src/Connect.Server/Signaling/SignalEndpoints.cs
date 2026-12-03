using System.Security.Claims;
using Connect.Server.Data;
using Connect.Server.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Connect.Server.Signaling;

public static class SignalEndpoints
{
    public static void MapSignalEndpoints(this WebApplication app)
    {
        app.MapPost("/api/connections", async (ConnectionRequest request, HttpContext http, ConnectDbContext db, SignalBroker broker, AuthGates gates) =>
        {
            await gates.SessionGate.WaitAsync(http.RequestAborted);
            try
            {
                var owner = http.User.FindFirstValue(ClaimTypes.NameIdentifier)!;
                var session = await AccountEndpoints.GetLoginSessionAsync(http);
                if (session is null) return Results.Json(new { error = "fresh_login_required" }, statusCode: 401);
                if (request.DeviceId is null || request.DeviceId.Length != 32 || !await db.Devices.AnyAsync(x => x.Id == request.DeviceId && x.OwnerId == owner, http.RequestAborted))
                    return Results.NotFound();
                var (connection, error) = await broker.CreateConnectionAsync(owner, session.Value.Id, session.Value.FamilyId, session.Value.ExpiresAt, request.DeviceId, request.RelayOnly, request.BrowserInstance, request.DirectOnly);
                if (connection is not null) return Results.Ok(connection);
                return error == "fresh_login_required"
                    ? Results.Json(new { error }, statusCode: 401)
                    : Results.Conflict(new { error });
            }
            finally { gates.SessionGate.Release(); }
        }).RequireAuthorization().BrowserMutation().RequireRateLimiting("device");

        app.MapPost("/api/telemetry/ice", async (HttpContext http, IceTelemetryStore store, ILoggerFactory loggerFactory) =>
        {
            var owner = http.User.FindFirstValue(ClaimTypes.NameIdentifier)!;
            var session = await AccountEndpoints.GetLoginSessionAsync(http);
            if (session is null) return Results.Json(new { error = "fresh_login_required" }, statusCode: 401);
            if (http.Request.ContentLength > 4096) return Results.StatusCode(413);
            using var reader = new StreamReader(http.Request.Body);
            var raw = await reader.ReadToEndAsync(http.RequestAborted);
            if (raw.Length is 0 or > 4096) return Results.BadRequest();
            try
            {
                using var doc = System.Text.Json.JsonDocument.Parse(raw);
                if (doc.RootElement.ValueKind != System.Text.Json.JsonValueKind.Object) return Results.BadRequest();
                var sanitized = new string(doc.RootElement.GetRawText().Where(c => !char.IsControl(c)).Take(2048).ToArray());
                store.Add(owner, sanitized);
                loggerFactory.CreateLogger("Connect.IceTelemetry").LogDebug("ICE telemetry: {Payload}", sanitized);
                return Results.NoContent();
            }
            catch (System.Text.Json.JsonException) { return Results.BadRequest(); }
        }).RequireAuthorization().BrowserMutation().RequireRateLimiting("device");

        app.MapGet("/api/telemetry/ice", async (HttpContext http, IceTelemetryStore store) =>
        {
            var owner = http.User.FindFirstValue(ClaimTypes.NameIdentifier)!;
            var session = await AccountEndpoints.GetLoginSessionAsync(http);
            if (session is null) return Results.Json(new { error = "fresh_login_required" }, statusCode: 401);
            return Results.Ok(new { entries = store.List(owner) });
        }).RequireAuthorization().RequireRateLimiting("device");

        // HTTP/1.1 WebSockets use GET; HTTP/2 WebSockets use extended CONNECT.
        app.MapMethods("/ws/device", ["GET", "CONNECT"], (HttpContext http, SignalBroker broker) => broker.RunDeviceAsync(http))
            .RequireRateLimiting("ws");
        app.MapMethods("/ws/browser/{id}", ["GET", "CONNECT"], async (string id, HttpContext http, SignalBroker broker, IOptions<ConnectOptions> configured) =>
        {
            if (!SecurityPolicy.SameOrigin(http.Request, configured.Value)) { http.Response.StatusCode = 403; return; }
            await broker.RunBrowserAsync(http, id);
        }).RequireAuthorization().RequireRateLimiting("ws");
    }

    public sealed record ConnectionRequest(string? DeviceId, bool RelayOnly = false, Guid? BrowserInstance = null, bool DirectOnly = false);
}

public sealed class IceTelemetryStore
{
    private const int Capacity = 50;
    private const int MaximumOwners = 256;
    private readonly object _gate = new();
    private readonly Dictionary<string, Queue<IceTelemetryRecord>> _byOwner = new(StringComparer.Ordinal);
    private readonly LinkedList<string> _ownerOrder = new();

    public void Add(string ownerId, string payload)
    {
        var record = new IceTelemetryRecord(DateTimeOffset.UtcNow, System.Text.Json.JsonDocument.Parse(payload).RootElement.Clone());
        lock (_gate)
        {
            if (!_byOwner.TryGetValue(ownerId, out var queue))
            {
                while (_byOwner.Count >= MaximumOwners && _ownerOrder.First is { } oldest)
                {
                    _ownerOrder.RemoveFirst();
                    _byOwner.Remove(oldest.Value);
                }
                _byOwner[ownerId] = queue = new Queue<IceTelemetryRecord>(Capacity);
                _ownerOrder.AddLast(ownerId);
            }
            while (queue.Count >= Capacity) queue.Dequeue();
            queue.Enqueue(record);
        }
    }

    public IceTelemetryRecord[] List(string ownerId)
    {
        lock (_gate)
        {
            return _byOwner.TryGetValue(ownerId, out var queue) ? queue.Reverse().ToArray() : [];
        }
    }

    public sealed record IceTelemetryRecord(DateTimeOffset RecordedAt, System.Text.Json.JsonElement Payload);
}
