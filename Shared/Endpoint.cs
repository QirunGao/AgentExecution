using System.Security.Cryptography;
using System.Text;
using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

internal record Endpoint(string Name, bool Test, bool Admin, bool AdminEnabled)
{
    public const string HostName = "AgentExecution";
    public const string AdminName = "AgentExecutionAdmin";
    public string ServiceName => Admin ? AdminName : HostName;

    public static Endpoint Create(string? testHome, bool adminEnabled)
    {
        if (testHome == null)
            return new(HostName, false, false, adminEnabled);
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(testHome.ToUpperInvariant()));
        return new("AgentExecution.Test." + Convert.ToHexString(hash), true, false, adminEnabled);
    }

    public static string TestPairingFile(string home, bool admin) =>
        Path.Combine(home, admin ? "test-admin-auth.bin" : "test-auth.bin");

    public static bool TryGetAdminEnabled(string? testHome, out bool enabled)
    {
        try
        {
            enabled = testHome == null ? ServicePeer.AdminRegistered()
                : File.Exists(TestPairingFile(testHome, admin: true));
            return true;
        }
        catch (Win32Exception error)
        {
            Console.Error.WriteLine($"Cannot query {AdminName} in SCM ({error.NativeErrorCode}): {error.Message}");
            enabled = false;
            return false;
        }
    }

    public Endpoint AdminEndpoint() => new(Test ? Name + ".Admin" : AdminName, Test, true, true);

    public NamedPipeClientStream CreateClient() => Test
        ? new(".", Name, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly)
        : new(".", Name, PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize,
            PipeOptions.Asynchronous, TokenImpersonationLevel.Identification, HandleInheritability.None);
}

// Authenticate the server before writing any request, including an OTP.
internal static class ServicePeer
{
    [DllImport("kernel32.dll")]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);

    private sealed class ServiceHandle() : SafeHandleZeroOrMinusOneIsInvalid(true)
    {
        protected override bool ReleaseHandle() => CloseServiceHandle(handle);
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ServiceHandle OpenSCManager(string? machine, string? database, uint access);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ServiceHandle OpenService(ServiceHandle manager, string name, uint access);

    [DllImport("advapi32.dll")]
    private static extern bool QueryServiceStatusEx(ServiceHandle service, int level,
        out Status status, int size, out int needed);

    [StructLayout(LayoutKind.Sequential)]
    private struct Status
    {
        public uint Type, State, Controls, ExitCode, SpecificCode, Checkpoint, WaitHint, Pid, Flags;
    }

    [DllImport("advapi32.dll")]
    private static extern bool CloseServiceHandle(IntPtr handle);

    [DllImport("kernel32.dll")]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint pid);

    public static bool IsHost(NamedPipeServerStream pipe) =>
        GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint pid) && Matches(Endpoint.HostName, pid);

    public static bool IsServer(NamedPipeClientStream pipe, string name) =>
        GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint pid) && Matches(name, pid);

    private static ServiceHandle? OpenForQuery(string name)
    {
        const uint connect = 1, queryStatus = 4;
        const int serviceDoesNotExist = 1060;
        using var manager = OpenSCManager(null, null, connect);
        if (manager.IsInvalid)
            throw new Win32Exception();
        var service = OpenService(manager, name, queryStatus);
        if (!service.IsInvalid)
            return service;
        int error = Marshal.GetLastPInvokeError();
        service.Dispose();
        if (error == serviceDoesNotExist)
            return null;
        throw new Win32Exception(error);
    }

    public static bool AdminRegistered()
    {
        using var service = OpenForQuery(Endpoint.AdminName);
        return service != null;
    }

    private static bool Matches(string name, uint pid)
    {
        try
        {
            using var service = OpenForQuery(name);
            return service != null &&
                QueryServiceStatusEx(service, 0, out var status, Marshal.SizeOf<Status>(), out _) &&
                status.State == 4 && status.Pid != 0 && pid == status.Pid;
        }
        catch (Win32Exception)
        {
            return false;
        }
    }
}
