using System.Security.Principal;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

bool test = args is [_, "--home", _];
if ((!test && args.Length != 1) || (test && !Path.IsPathFullyQualified(args[2])) ||
    args[0] is not ("init" or "init-admin" or "serve-admin" or "serve" or "status"))
{
    Console.Error.WriteLine("Usage: AgentExecution (init|init-admin|serve|serve-admin|status) [--home ABSOLUTE_TEST_DIRECTORY]");
    return 2;
}

bool admin = args[0] is "init-admin" or "serve-admin";
bool enrolling = args[0] is "init" or "init-admin";
var home = test ? args[2] : Path.Combine(
    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), admin ? Endpoint.AdminName : Endpoint.HostName);
home = Path.TrimEndingDirectorySeparator(Path.GetFullPath(home));
var pairingFile = test ? Endpoint.TestPairingFile(home, admin) : Path.Combine(home, "auth.bin");
bool enabled = false;
SecurityIdentifier? serviceSid = null;
if (!test && args[0] != "status")
{
    try
    {
        var name = admin ? Endpoint.AdminName : Endpoint.HostName;
        serviceSid = (SecurityIdentifier)new NTAccount(@"NT SERVICE\" + name).Translate(typeof(SecurityIdentifier));
        PairingStorage.Validate(pairingFile, serviceSid, enrolling);
    }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or IdentityNotMappedException
        or System.ComponentModel.Win32Exception)
    {
        Console.Error.WriteLine($"Cannot verify pairing storage: {ex.Message}");
        return 1;
    }
}
if (args[0] == "serve" || (args[0] == "init-admin" && !test))
{
    if (!Endpoint.TryGetAdminEnabled(test ? home : null, out enabled))
        return 1;
}
if (enrolling)
{
    if (test)
    {
        Directory.CreateDirectory(home);
    }
    else
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(
            WindowsBuiltInRole.Administrator) ||
            (admin && !enabled))
        {
            Console.Error.WriteLine("Install AgentExecution first and run init as administrator.");
            return 1;
        }
    }
    return Verifier.Initialize(pairingFile, admin, test) ? 0 : 1;
}

var endpoint = Endpoint.Create(test ? home : null, enabled);
if (admin) endpoint = endpoint.AdminEndpoint();

if (args[0] == "status")
{
    using var client = new PipeClient(endpoint);
    var response = await client.Request("host_status", null, CancellationToken.None);
    Console.WriteLine(response.GetRawText());
    return response.GetProperty("ok").GetBoolean() ? 0 : 1;
}

var builder = Host.CreateEmptyApplicationBuilder(new HostApplicationBuilderSettings
{
    ContentRootPath = AppContext.BaseDirectory,
    ApplicationName = "AgentExecution"
});
builder.Logging.ClearProviders();
builder.Services.AddSingleton(endpoint);
if (!test)
{
    using var identity = WindowsIdentity.GetCurrent();
    if (admin ? !identity.IsSystem : !identity.User!.IsWellKnown(WellKnownSidType.LocalServiceSid))
    {
        Console.Error.WriteLine("Unexpected service account.");
        return 1;
    }
    if (!admin)
        WindowsProcess.ProtectHost(identity, serviceSid!);
}
// The admin endpoint inherits SYSTEM in production and the interactive account under --home.
builder.Services.AddSingleton(admin ? ExecutionMode.InheritHost
    : test ? ExecutionMode.RestrictedInteractive : ExecutionMode.RestrictedService(serviceSid!));
builder.Services.AddWindowsService(options => options.ServiceName = endpoint.ServiceName);
builder.Services.AddSingleton(_ => new Verifier(pairingFile));
builder.Services.AddHostedService<Listener>();
var host = builder.Build();
try
{
    await host.RunAsync();
    return Environment.ExitCode;
}
catch (Exception error)
{
    Console.Error.WriteLine($"Service unavailable: {error.GetType().Name} ({error.HResult:X})");
    return 1;
}
