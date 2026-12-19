using Microsoft.Win32.SafeHandles;
using System.ComponentModel;
using System.Runtime.InteropServices;

internal static class WindowsJob
{
    private const int BasicAccountingInformation = 1;
    private const int ExtendedLimitInformation = 9;

    // JOBOBJECT_EXTENDED_LIMIT_INFORMATION and JOBOBJECT_BASIC_ACCOUNTING_INFORMATION (win-x64).
    [StructLayout(LayoutKind.Explicit, Size = 144)]
    private struct Limits
    {
        [FieldOffset(16)] public uint Flags;
    }

    [StructLayout(LayoutKind.Explicit, Size = 48)]
    private struct Accounting
    {
        [FieldOffset(40)] public uint ActiveProcesses;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeFileHandle CreateJobObjectW(nint attributes, nint name);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(SafeFileHandle job, int type, ref Limits limits, int size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool QueryInformationJobObject(SafeFileHandle job, int type, out Accounting info, int size, nint returned);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateJobObject(SafeFileHandle job, uint exitCode);

    public static SafeFileHandle Create()
    {
        const uint killOnClose = 0x2000;
        var job = CreateJobObjectW(0, 0);
        var limits = new Limits { Flags = killOnClose };
        if (job.IsInvalid || !SetInformationJobObject(job, ExtendedLimitInformation, ref limits, Marshal.SizeOf<Limits>()))
        {
            var error = new Win32Exception();
            job.Dispose();
            throw error;
        }
        return job;
    }

    public static async Task TerminateAsync(SafeFileHandle job, CancellationToken cleanup)
    {
        if (!TerminateJobObject(job, 1))
            throw new Win32Exception();
        while (true)
        {
            if (!QueryInformationJobObject(job, BasicAccountingInformation, out var info, Marshal.SizeOf<Accounting>(), 0))
                throw new Win32Exception();
            if (info.ActiveProcesses == 0)
                return;
            await Task.Delay(10, cleanup);
        }
    }
}
