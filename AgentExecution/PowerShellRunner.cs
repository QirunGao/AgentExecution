using System.ComponentModel;
using System.IO.Pipes;
using System.Text;

internal static class PowerShellRunner
{
    // Both streams must fit in one 1 MiB frame even at six JSON bytes per UTF-16 unit.
    private const int StreamLimit = 80 * 1024;

    private const string Utf8Prefix = "[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)\n";

    private static async Task<(string Text, bool Truncated)> CaptureAsync(StreamReader stream)
    {
        var buffer = new char[4096];
        var output = new StringBuilder();
        bool truncated = false;
        // Continue draining after the limit so a full pipe cannot block the child.
        int count;
        while ((count = await stream.ReadAsync(buffer.AsMemory())) > 0)
        {
            int keep = Math.Min(count, StreamLimit - output.Length);
            output.Append(buffer, 0, keep);
            truncated |= keep < count;
        }
        if (truncated && char.IsHighSurrogate(output[^1]))
            output.Length--;
        return (output.ToString(), truncated);
    }

    public static async Task<object> RunAsync(string command, ExecutionMode mode, CancellationToken stop)
    {
        bool started = false;
        try
        {
            using var output = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.Inheritable);
            using var error = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.Inheritable);
            using var outputReader = new StreamReader(output, Encoding.UTF8);
            using var errorReader = new StreamReader(error, Encoding.UTF8);
            using var job = WindowsJob.Create();
            using var process = WindowsProcess.Start(Utf8Prefix + command, mode, job, output, error);
            started = true;
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
            deadline.CancelAfter(Wire.RunLimit);
            var stdout = CaptureAsync(outputReader);
            var stderr = CaptureAsync(errorReader);
            int? exitCode = null;
            try
            {
                exitCode = await WindowsProcess.WaitAsync(process, deadline.Token);
            }
            catch (OperationCanceledException) when (deadline.IsCancellationRequested)
            {
                // Cleanup has a separate budget, including when the service is stopping.
            }

            // Descendants may keep the output pipes open after PowerShell exits.
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            await WindowsJob.TerminateAsync(job, cleanup.Token);
            await Task.WhenAll(stdout, stderr).WaitAsync(cleanup.Token);
            stop.ThrowIfCancellationRequested();
            if (exitCode == null)
                return Wire.Error("TIMED_OUT");
            var result = await stdout;
            var errors = await stderr;
            return new { ok = true, exit_code = exitCode, stdout = result.Text,
                stderr = errors.Text, truncated = result.Truncated || errors.Truncated };
        }
        catch (Exception ex) when (ex is Win32Exception or IOException or UnauthorizedAccessException
            or System.Security.Principal.IdentityNotMappedException or OperationCanceledException)
        {
            stop.ThrowIfCancellationRequested();
            int code = ex is Win32Exception native ? native.NativeErrorCode : ex.HResult;
            Console.Error.WriteLine($"PowerShell failed: {ex.GetType().Name} ({code})");
            return Wire.Error(started ? "RESULT_UNKNOWN" : "START_FAILED");
        }
    }
}
