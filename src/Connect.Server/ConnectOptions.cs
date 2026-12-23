namespace Connect.Server;

public sealed class ConnectOptions
{
    public string PublicOrigin { get; set; } = "https://lnk.tlbx.ai";
    public string WorkspaceOrigin { get; set; } = "https://workspace.lnk.tlbx.ai";
    public string PreviewOrigin { get; set; } = "https://preview.lnk.tlbx.ai";
    public string DataDirectory { get; set; } = "data";
    public string TurnSecret { get; set; } = "";
    public string[] TurnUrls { get; set; } = [];
    public string[] StunUrls { get; set; } = [];
    public bool EnableGeoIp { get; set; } = true;
    public string[] KnownProxies { get; set; } = [];
    public string[] KnownNetworks { get; set; } = [];
    // Optional stable, human-readable links keyed by the public device ID.
    // Disclosed only to holders of the vault token, never as a public inventory.
    public Dictionary<string, string> DeviceLinks { get; set; } = [];

    public OriginTrio CanonicalOrigins => new(PublicOrigin, WorkspaceOrigin, PreviewOrigin);

    public OriginTrio? ResolveOrigins(HostString host) => CanonicalOrigins.Contains(host) ? CanonicalOrigins : null;

    public string? PublicOriginFor(HttpRequest request) => CanonicalOrigins.IsPublic(request.Host) ? PublicOrigin : null;

    public string? OriginFor(HttpRequest request)
    {
        var origins = ResolveOrigins(request.Host);
        return origins is null ? null : origins.IsPublic(request.Host) ? origins.PublicOrigin
            : origins.IsWorkspace(request.Host) ? origins.WorkspaceOrigin : origins.PreviewOrigin;
    }
}

public sealed record OriginTrio(string PublicOrigin, string WorkspaceOrigin, string PreviewOrigin)
{
    public bool IsPublic(HostString host) => Matches(host, PublicOrigin);
    public bool IsWorkspace(HostString host) => Matches(host, WorkspaceOrigin);
    public bool IsPreview(HostString host) => Matches(host, PreviewOrigin);
    public bool Contains(HostString host) => IsPublic(host) || IsWorkspace(host) || IsPreview(host);
    private static bool Matches(HostString host, string origin) => string.Equals(host.Value, new Uri(origin).Authority, StringComparison.OrdinalIgnoreCase);
}
