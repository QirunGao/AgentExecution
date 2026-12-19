using System.IO.Pipes;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using System.Text.Json;

internal sealed class PipeClient(Endpoint endpoint) : IDisposable
{
    private readonly SemaphoreSlim gate = new(1, 1);
    private NamedPipeClientStream? channel;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool PeekNamedPipe(SafePipeHandle pipe, nint buffer, uint size,
        nint read, out uint available, nint remaining);

    private async Task ConnectAsync(CancellationToken token)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(3));
        channel = endpoint.CreateClient();
        await channel.ConnectAsync(deadline.Token);
        if (!endpoint.Test && !ServicePeer.IsServer(channel, endpoint.ServiceName))
            throw new UnauthorizedAccessException("Unexpected service process.");
    }

    public async Task<JsonElement> Request(string method, object? args, CancellationToken cancellation)
    {
        bool run = method is "host_run" or "host_run_admin";
        using var budget = run ? null : CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        budget?.CancelAfter(TimeSpan.FromSeconds(12));
        var token = budget?.Token ?? cancellation;
        bool sent = false;
        bool acquired = false;
        try
        {
            await gate.WaitAsync(token);
            acquired = true;
            // Reconnect only before submission. Never replay a request after a lost reply.
            if (channel != null && !PeekNamedPipe(channel.SafePipeHandle, 0, 0, 0, out _, 0))
                Disconnect();
            if (channel == null)
                await ConnectAsync(token);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            var id = Guid.NewGuid();

            await Wire.WriteAsync(channel!, new { v = 1, id, method, @params = args ?? new { } }, timeout.Token);
            sent = true;
            if (run)
                timeout.CancelAfter(Wire.RunLimit + TimeSpan.FromSeconds(
                    method == "host_run_admin" && !endpoint.Admin ? 20 : 10));
            var (replyId, reply) = await Wire.ReadAsync(channel!, timeout.Token);
            if (replyId != id)
                throw new InvalidDataException("Unexpected response");
            if (!Wire.Supported(reply))
            {
                Disconnect();
                return JsonSerializer.SerializeToElement(Wire.Error("UNSUPPORTED_VERSION"));
            }
            if (!reply.TryGetProperty("result", out var result) || result.ValueKind != JsonValueKind.Object
                || !result.TryGetProperty("ok", out var ok) || ok.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                throw new InvalidDataException("Invalid result");
            return result;
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException
            or UnauthorizedAccessException or InvalidDataException or JsonException)
        {
            Console.Error.WriteLine($"Transport failed: {ex.GetType().Name} ({ex.HResult:X})");
            if (acquired)
                Disconnect();
            cancellation.ThrowIfCancellationRequested();
            if (run && sent)
                return JsonSerializer.SerializeToElement(new { ok = false, code = "RESULT_UNKNOWN",
                    message = "Command result unknown. Check its effects before resubmitting." });
            return JsonSerializer.SerializeToElement(Wire.Error("SERVICE_UNAVAILABLE"));
        }
        finally
        {
            if (acquired)
                gate.Release();
        }
    }

    private void Disconnect()
    {
        channel?.Dispose();
        channel = null;
    }

    public void Dispose()
    {
        Disconnect();
        gate.Dispose();
    }
}
