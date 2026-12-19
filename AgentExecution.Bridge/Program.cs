using ModelContextProtocol.Server;

string? testHome = null;
if (args is ["--home", var path] && Path.IsPathFullyQualified(path))
    testHome = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
else if (args.Length != 0)
{
    Console.Error.WriteLine("Usage: AgentExecution.Bridge [--home ABSOLUTE_TEST_DIRECTORY]");
    return 2;
}

if (!Endpoint.TryGetAdminEnabled(testHome, out bool enabled))
    return 1;

using var client = new PipeClient(Endpoint.Create(testHome, enabled));
var tools = new HostTools(client);
var options = new McpServerOptions
{
    ServerInstructions = """
        AgentExecution runs PowerShell commands on the Windows machine that hosts this bridge.

        Check authorization with host_status. If needed, ask the user for a current six-digit
        code from the standard AgentExecution authenticator entry and pass it to host_auth.
        Reuse the same authorization for multiple commands on this connection for up to
        five minutes, even if a command fails to start. Call host_release only if the
        user asks to end authorization.

        Use host_run for ordinary commands. It starts a fresh PowerShell process as LocalService
        for each call. If host_run_admin is available, use it only when the user explicitly
        approves the complete final command shown by the harness. Obtain new approval after edits.
        This runs as SYSTEM. It requires an authorized connection
        and a fresh code from the separate administrator authenticator entry for each command.

        If a call returns RESULT_UNKNOWN, check whether the command already took effect before
        considering a retry. Never retry a SYSTEM command automatically.
        """,
    ToolCollection =
    [
        McpServerTool.Create(tools.Status),
        McpServerTool.Create(tools.Authenticate),
        McpServerTool.Create(tools.Run),
        McpServerTool.Create(tools.Release)
    ]
};
if (enabled)
    options.ToolCollection.Add(McpServerTool.Create(tools.RunAdmin));

await using var server = McpServer.Create(new StdioServerTransport(options), options);
await server.RunAsync();
return 0;
