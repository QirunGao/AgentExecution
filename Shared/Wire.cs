using System.Buffers.Binary;
using System.Text.Json;

internal static class Wire
{
    public static readonly TimeSpan RunLimit = TimeSpan.FromSeconds(30);
    private const int MaxBytes = 1 << 20;
    private static readonly JsonDocumentOptions Options = new() { AllowDuplicateProperties = false };
    public static object Error(string code) => new { ok = false, code };

    public static string ReadString(JsonElement value)
    {
        try { return value.GetString()!; }
        catch (InvalidOperationException ex) { throw new InvalidDataException("Invalid JSON string", ex); }
    }

    public static async Task<(Guid Id, JsonElement Message)> ReadAsync(Stream stream, CancellationToken token,
        TimeSpan? idleLimit = null)
    {
        byte[] header = new byte[4];
        using var frame = CancellationTokenSource.CreateLinkedTokenSource(token);
        if (idleLimit is TimeSpan limit)
            frame.CancelAfter(limit);
        await stream.ReadExactlyAsync(header.AsMemory(0, 1), frame.Token);
        frame.CancelAfter(TimeSpan.FromSeconds(5));
        await stream.ReadExactlyAsync(header.AsMemory(1), frame.Token);
        uint size = BinaryPrimitives.ReadUInt32LittleEndian(header);
        if (size is 0 or > MaxBytes)
            throw new InvalidDataException("Invalid frame length");
        byte[] body = new byte[size];
        await stream.ReadExactlyAsync(body, frame.Token);
        var root = JsonElement.Parse(body, Options);
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("id", out var id)
            || id.ValueKind != JsonValueKind.String || !id.TryGetGuid(out var guid))
            throw new InvalidDataException("Invalid envelope");
        return (guid, root);
    }

    public static bool Supported(JsonElement message) =>
        message.TryGetProperty("v", out var version) && version.ValueKind == JsonValueKind.Number
        && version.TryGetInt32(out int value) && value == 1;

    public static async Task WriteAsync(Stream stream, object message, CancellationToken token)
    {
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(message);
        if (body.Length > MaxBytes)
            throw new InvalidDataException("Oversized frame");
        byte[] header = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(header, (uint)body.Length);
        await stream.WriteAsync(header, token);
        await stream.WriteAsync(body, token);
    }
}
