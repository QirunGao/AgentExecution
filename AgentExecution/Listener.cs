using System.Diagnostics;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Extensions.Hosting;

internal sealed class Listener(Endpoint endpoint, Verifier verifier, ExecutionMode mode) : BackgroundService
{
    private const int Capacity = 8;
    private readonly List<NamedPipeServerStream> listeners = [];

    private NamedPipeServerStream CreateServer(PipeOptions options)
    {
        if (endpoint.Test)
            return new(endpoint.Name, PipeDirection.InOut, Capacity, PipeTransmissionMode.Byte,
                options | PipeOptions.CurrentUserOnly);

        var acl = new PipeSecurity();
        acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            PipeAccessRights.FullControl, AccessControlType.Deny));
        acl.AddAccessRule(new PipeAccessRule(new NTAccount(@"NT SERVICE\" + endpoint.ServiceName),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        // GenericWrite would also grant CreateNewInstance. Request only data access.
        IdentityReference client = endpoint.Admin ? new NTAccount(@"NT SERVICE\" + Endpoint.HostName)
            : new SecurityIdentifier(WellKnownSidType.InteractiveSid, null);
        acl.AddAccessRule(new PipeAccessRule(client,
            PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return NamedPipeServerStreamAcl.Create(endpoint.Name, PipeDirection.InOut, Capacity,
            PipeTransmissionMode.Byte, options, 0, 0, acl);
    }

    public override Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            for (int i = 0; i < Capacity; i++)
            {
                var options = PipeOptions.Asynchronous;
                if (i == 0)
                    options |= PipeOptions.FirstPipeInstance;
                listeners.Add(CreateServer(options));
            }
            return base.StartAsync(cancellationToken);
        }
        catch
        {
            foreach (var pipe in listeners)
                pipe.Dispose();
            throw;
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        var workers = listeners.Select(pipe => ListenAsync(pipe, lifetime.Token)).ToArray();
        await Task.WhenAny(workers);
        if (!stoppingToken.IsCancellationRequested)
            Environment.ExitCode = 1;
        await lifetime.CancelAsync();
        try
        {
            await Task.WhenAll(workers);
        }
        finally
        {
            foreach (var pipe in listeners)
                pipe.Dispose();
        }
    }

    private async Task ListenAsync(NamedPipeServerStream pipe, CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            await pipe.WaitForConnectionAsync(stop);
            try
            {
                if (endpoint.Admin && !endpoint.Test && !ServicePeer.IsHost(pipe))
                    continue;
                var connection = new HostConnection(endpoint, verifier, mode);
                while (true)
                {
                    var (id, request) = await Wire.ReadAsync(pipe, stop, connection.IdleLimit);
                    var result = await connection.HandleAsync(request, stop);
                    using var writeTimeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
                    writeTimeout.CancelAfter(TimeSpan.FromSeconds(5));
                    await Wire.WriteAsync(pipe, new { v = 1, id, result }, writeTimeout.Token);
                }
            }
            catch (Exception ex) when (ex is IOException or JsonException or InvalidDataException
                || ex is OperationCanceledException && !stop.IsCancellationRequested)
            {
                // Discard the connection's grant before accepting another client.
            }
            finally
            {
                if (!stop.IsCancellationRequested)
                    pipe.Disconnect();
            }
        }
    }
}

internal sealed class HostConnection(Endpoint endpoint, Verifier verifier, ExecutionMode mode)
{
    private long? granted;

    private TimeSpan GrantRemaining => granted is long start
        ? TimeSpan.FromSeconds(300) - Stopwatch.GetElapsedTime(start)
        : TimeSpan.Zero;

    // A grant can expire while a command runs. Allow the client to read its reply
    // under the normal unauthenticated idle limit before disconnecting.
    public TimeSpan IdleLimit
    {
        get
        {
            var remaining = GrantRemaining;
            return remaining > TimeSpan.Zero ? remaining : TimeSpan.FromSeconds(15);
        }
    }

    private object Status()
    {
        int seconds = Math.Max(0, (int)Math.Ceiling(GrantRemaining.TotalSeconds));
        return new { ok = true, authorized = seconds > 0, remaining_seconds = seconds };
    }

    private static string? ReadCode(JsonElement input) =>
        input.TryGetProperty("otp", out var otp) && otp.ValueKind == JsonValueKind.String &&
        Wire.ReadString(otp) is { Length: 6 } code && code.All(char.IsAsciiDigit) ? code : null;

    private object? Consume(string code)
    {
        var (error, retry) = verifier.Consume(code);
        if (error == "RATE_LIMITED")
            return new { ok = false, code = error, retry_after_seconds = retry };
        return error == null ? null : Wire.Error(error);
    }

    public async Task<object> HandleAsync(JsonElement request, CancellationToken stop)
    {
        if (!Wire.Supported(request))
            return Wire.Error("UNSUPPORTED_VERSION");
        if (request.GetPropertyCount() != 4 ||
            !request.TryGetProperty("method", out var method) || method.ValueKind != JsonValueKind.String ||
            !request.TryGetProperty("params", out var input) || input.ValueKind != JsonValueKind.Object)
            return Wire.Error("INVALID_ARGUMENT");
        var name = Wire.ReadString(method);
        if (endpoint.Admin && name != "host_run_admin")
            return Wire.Error("UNKNOWN_METHOD");
        int count = input.GetPropertyCount();
        switch (name)
        {
            case "host_status":
            case "host_release":
                if (count != 0)
                    return Wire.Error("INVALID_ARGUMENT");
                if (name == "host_release")
                    granted = null;
                return Status();
            case "host_auth":
                if (count != 1 || ReadCode(input) is not string code)
                    return Wire.Error("INVALID_ARGUMENT");
                if (GrantRemaining > TimeSpan.Zero)
                    return Wire.Error("ALREADY_AUTHORIZED");
                if (Consume(code) is { } failure)
                    return failure;
                granted = Stopwatch.GetTimestamp();
                return Status();
            case "host_run":
            case "host_run_admin" when endpoint.AdminEnabled:
                bool elevated = name == "host_run_admin";
                if (count != (elevated ? 2 : 1))
                    return Wire.Error("INVALID_ARGUMENT");
                if (!endpoint.Admin && GrantRemaining <= TimeSpan.Zero)
                    return Wire.Error("AUTH_REQUIRED");
                if (!input.TryGetProperty("command", out var command) || command.ValueKind != JsonValueKind.String)
                    return Wire.Error("INVALID_ARGUMENT");
                var text = Wire.ReadString(command);
                if (string.IsNullOrWhiteSpace(text) || text.Contains('\0'))
                    return Wire.Error("INVALID_ARGUMENT");
                if (elevated)
                {
                    if (ReadCode(input) is not string adminCode)
                        return Wire.Error("INVALID_ARGUMENT");
                    if (!endpoint.Admin)
                    {
                        using var admin = new PipeClient(endpoint.AdminEndpoint());
                        return await admin.Request(name, input, stop);
                    }
                    // Commit this OTP before launch, without granting an admin session.
                    if (Consume(adminCode) is { } denied)
                        return denied;
                }
                return await PowerShellRunner.RunAsync(text, mode, stop);
            default:
                return Wire.Error("UNKNOWN_METHOD");
        }
    }
}
