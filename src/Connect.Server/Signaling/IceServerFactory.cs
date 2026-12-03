using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;

namespace Connect.Server.Signaling;

public sealed record IceServer(string[] Urls, string? Username = null, string? Credential = null);

public sealed class IceServerFactory(IOptions<ConnectOptions> configured)
{
    public IceServer[] Create(string connectionId, bool directOnly = false)
    {
        var options = configured.Value;
        var servers = new List<IceServer>();
        if (options.StunUrls.Length > 0) servers.Add(new(options.StunUrls));
        if (!directOnly && options.TurnUrls.Length > 0 && options.TurnSecret.Length >= 32)
        {
            // Keep TURN credentials short-lived (30 min) so logged-out/revoked clients cannot
            // mint new relay allocations for hours; coturn preserves active allocations.
            var username = (DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 30 * 60).ToString(CultureInfo.InvariantCulture) + ":" + connectionId;
            var credential = Convert.ToBase64String(HMACSHA1.HashData(Encoding.UTF8.GetBytes(options.TurnSecret), Encoding.UTF8.GetBytes(username)));
            servers.Add(new(options.TurnUrls, username, credential));
        }
        return servers.ToArray();
    }
}
