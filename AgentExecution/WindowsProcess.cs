using Microsoft.Win32.SafeHandles;
using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;

internal sealed class ExecutionMode
{
    public static readonly ExecutionMode InheritHost = new() { Inherit = true };
    public static readonly ExecutionMode RestrictedInteractive = new();
    public static ExecutionMode RestrictedService(SecurityIdentifier sid) => new() { ServiceSid = sid };
    public bool Inherit { get; private init; }
    public SecurityIdentifier? ServiceSid { get; private init; }
    private ExecutionMode() { }
}

internal static class WindowsProcess
{
    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfoEx
    {
        public int Size;
        public nint Reserved, Desktop, Title;
        public uint X, Y, Width, Height, Columns, Rows, Fill, Flags;
        public ushort Show, ReservedSize;
        public nint ReservedBytes, Input, Output, Error, Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInfo
    {
        public nint Process, Thread;
        public uint ProcessId, ThreadId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SidEntry
    {
        public nint Sid;
        public uint Attributes;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CreateRestrictedToken(SafeAccessTokenHandle source, uint flags,
        uint disabledCount, ref SidEntry disabled, uint privilegeCount, nint privileges,
        uint restrictedCount, nint restricted, out SafeAccessTokenHandle token);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetKernelObjectSecurity(nint handle, uint information, byte[] descriptor);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool InitializeProcThreadAttributeList(nint list, int count, int flags, ref nuint bytes);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern unsafe bool UpdateProcThreadAttribute(nint list, uint flags, nuint attribute,
        nint* value, nuint size, nint previous, nint returned);

    [DllImport("kernel32.dll")]
    private static extern void DeleteProcThreadAttributeList(nint list);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool CreateProcessAsUserW(SafeAccessTokenHandle token, string app, char[] command,
        nint processSecurity, nint threadSecurity, bool inherit, uint flags, nint environment,
        nint directory, ref StartupInfoEx startup, out ProcessInfo process);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool CreateProcessW(string app, char[] command, nint processSecurity,
        nint threadSecurity, bool inherit, uint flags, nint environment, nint directory,
        ref StartupInfoEx startup, out ProcessInfo process);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(SafeProcessHandle process, uint milliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeProcess(SafeProcessHandle process, out int exitCode);

    public static void ProtectHost(WindowsIdentity identity, SecurityIdentifier sid)
    {
        if (!new WindowsPrincipal(identity).IsInRole(sid))
            throw new UnauthorizedAccessException("Standard service SID missing.");

        // OWNER RIGHTS prevents shared LocalService ownership from implicitly granting WRITE_DAC.
        var acl = new RawSecurityDescriptor($"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{sid})(A;;RC;;;OW)");
        var bytes = new byte[acl.BinaryLength];
        acl.GetBinaryForm(bytes, 0);
        const uint dacl = 4;
        if (!SetKernelObjectSecurity(-1, dacl, bytes) ||
            !SetKernelObjectSecurity(identity.Token, dacl, bytes))
            throw new Win32Exception();
    }

    private static unsafe SafeAccessTokenHandle RestrictedToken(SecurityIdentifier? sid)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var bytes = new byte[sid?.BinaryLength ?? 0];
        sid?.GetBinaryForm(bytes, 0);
        fixed (byte* pointer = bytes)
        {
            var disabled = new SidEntry { Sid = (nint)pointer };
            const uint disableMaxPrivilege = 1;
            if (!CreateRestrictedToken(identity.AccessToken, disableMaxPrivilege, sid == null ? 0u : 1u,
                ref disabled, 0, 0, 0, 0, out var token))
                throw new Win32Exception();
            return token;
        }
    }

    public static unsafe SafeProcessHandle Start(string script, ExecutionMode mode, SafeFileHandle job,
        AnonymousPipeServerStream output, AnonymousPipeServerStream error)
    {
        var app = Path.Combine(AppContext.BaseDirectory, "PowerShell", "pwsh.exe");
        // Escape backslashes immediately before quotes and the closing delimiter of the last argument.
        var escaped = Regex.Replace(script, @"(?<!\\)\\+(?=""|\z)", match => match.Value + match.Value)
            .Replace("\"", "\\\"");
        var command = $"\"{app}\" -NoProfile -NonInteractive -Command \"{escaped}\"\0".ToCharArray();
        using var input = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.Inheritable);
        using var token = mode.Inherit ? null : RestrictedToken(mode.ServiceSid);
        // Accessing ClientSafePipeHandle transfers ownership of each local copy.
        using var stdin = input.ClientSafePipeHandle;
        using var stdout = output.ClientSafePipeHandle;
        using var stderr = error.ClientSafePipeHandle;
        nint* handles = stackalloc nint[] { stdin.DangerousGetHandle(),
            stdout.DangerousGetHandle(), stderr.DangerousGetHandle() };
        nint jobHandle = job.DangerousGetHandle();
        nuint bytes = 0;
        InitializeProcThreadAttributeList(0, 2, 0, ref bytes);
        var list = Marshal.AllocHGlobal(checked((nint)bytes));
        try
        {
            if (!InitializeProcThreadAttributeList(list, 2, 0, ref bytes))
                throw new Win32Exception();
            try
            {
                const nuint handleList = 0x20002, jobList = 0x2000D;
                if (!UpdateProcThreadAttribute(list, 0, handleList, handles, 3 * (nuint)sizeof(nint), 0, 0) ||
                    !UpdateProcThreadAttribute(list, 0, jobList, &jobHandle, (nuint)sizeof(nint), 0, 0))
                    throw new Win32Exception();
                var startup = new StartupInfoEx
                {
                    Size = sizeof(StartupInfoEx), Flags = 0x100, // STARTF_USESTDHANDLES
                    Input = handles[0], Output = handles[1], Error = handles[2], Attributes = list
                };
                const uint extendedStartup = 0x80000, noWindow = 0x08000000;
                const uint flags = extendedStartup | noWindow;
                ProcessInfo info;
                bool created = token == null
                    ? CreateProcessW(app, command, 0, 0, true, flags, 0, 0, ref startup, out info)
                    : CreateProcessAsUserW(token, app, command, 0, 0, true, flags, 0, 0, ref startup, out info);
                if (!created)
                    throw new Win32Exception();
                using var thread = new SafeFileHandle(info.Thread, true);
                return new SafeProcessHandle(info.Process, true);
            }
            finally
            {
                DeleteProcThreadAttributeList(list);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(list);
            GC.KeepAlive(job);
        }
    }

    public static async Task<int> WaitAsync(SafeProcessHandle process, CancellationToken token)
    {
        const uint timeout = 258;
        uint status;
        while ((status = WaitForSingleObject(process, 0)) == timeout)
            await Task.Delay(20, token);
        if (status != 0 || !GetExitCodeProcess(process, out int code))
            throw new Win32Exception();
        return code;
    }
}
