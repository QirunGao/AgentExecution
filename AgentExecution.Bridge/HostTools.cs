using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

internal sealed class HostTools(PipeClient client)
{
    private async Task<CallToolResult> InvokeAsync(string method, object? args, CancellationToken token)
    {
        var result = await client.Request(method, args, token);
        return new CallToolResult
        {
            StructuredContent = result,
            Content = [new TextContentBlock { Text = result.GetRawText() }],
            IsError = !result.GetProperty("ok").GetBoolean()
        };
    }

    [McpServerTool(Name = "host_status")]
    public Task<CallToolResult> Status(CancellationToken token) => InvokeAsync("host_status", null, token);

    [McpServerTool(Name = "host_auth")]
    public Task<CallToolResult> Authenticate(string otp, CancellationToken token) =>
        InvokeAsync("host_auth", new { otp }, token);

    [McpServerTool(Name = "host_run")]
    [System.ComponentModel.Description("Run a command in a new pwsh.exe process on the authorized connection.")]
    public Task<CallToolResult> Run(string command, CancellationToken token) =>
        InvokeAsync("host_run", new { command }, token);

    [McpServerTool(Name = "host_release")]
    public Task<CallToolResult> Release(CancellationToken token) => InvokeAsync("host_release", null, token);

    [McpServerTool(Name = "host_run_admin")]
    [System.ComponentModel.Description("Run one command as SYSTEM. Requires normal authorization and a fresh admin OTP. Never retry automatically.")]
    public Task<CallToolResult> RunAdmin(string command, string otp, CancellationToken token) =>
        InvokeAsync("host_run_admin", new { command, otp }, token);
}
