namespace Connect.Server.Security;

/// <summary>Serializes registration and browser-session mutations.</summary>
public sealed class AuthGates : IDisposable
{
    public SemaphoreSlim RegistrationGate { get; } = new(1, 1);
    public SemaphoreSlim SessionGate { get; } = new(1, 1);
    public void Dispose() { RegistrationGate.Dispose(); SessionGate.Dispose(); }
}
