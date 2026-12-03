using System.Net.WebSockets;
using System.Threading.Channels;

namespace Connect.Server.Signaling;

internal sealed class SocketPeer : IAsyncDisposable
{
    private readonly Channel<byte[]> _outgoing = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(64) { SingleReader = true, FullMode = BoundedChannelFullMode.Wait });
    private readonly CancellationTokenSource _lifetime = new();
    private int _disposed;
    public SocketPeer(WebSocket socket)
    {
        Socket = socket;
        Token = _lifetime.Token;
    }
    public WebSocket Socket { get; }
    public CancellationToken Token { get; }

    public Task SendAsync(byte[] json)
    {
        Token.ThrowIfCancellationRequested();
        return _outgoing.Writer.TryWrite(json) ? Task.CompletedTask : EnqueueAsync(json);
    }

    private async Task EnqueueAsync(byte[] json)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(Token);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        await _outgoing.Writer.WriteAsync(json, timeout.Token);
    }

    public async Task FinishAsync(byte[] finalMessage)
    {
        try
        {
            _lifetime.CancelAfter(TimeSpan.FromSeconds(5));
            await SendAsync(finalMessage);
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or ChannelClosedException)
        {
            await DisposeAsync();
            return;
        }
        _outgoing.Writer.TryComplete();
    }

    public async Task WriteLoopAsync()
    {
        try
        {
            await foreach (var json in _outgoing.Reader.ReadAllAsync(Token))
            {
                await Socket.SendAsync(json.AsMemory(), WebSocketMessageType.Text, true, Token);
            }
        }
        catch (Exception ex) when (ex is WebSocketException or OperationCanceledException or ObjectDisposedException) { }
        finally
        {
            try { _lifetime.Cancel(); Socket.Abort(); }
            catch (ObjectDisposedException) { }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _outgoing.Writer.TryComplete();
        await _lifetime.CancelAsync();
        Socket.Abort();
        Socket.Dispose();
        _lifetime.Dispose();
    }
}
