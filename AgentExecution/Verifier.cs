using OtpNet;
using QRCoder;
using System.Security.Cryptography;
using System.Text;

internal sealed class Verifier : IDisposable
{
    private readonly FileStream file;
    private readonly Totp totp;
    private readonly Lock gate = new();
    private PairingState? state;
    private static readonly VerificationWindow Window = new(1, 0);

    public static bool Initialize(string path, bool admin, bool test)
    {
        if (File.Exists(path))
        {
            Console.Error.WriteLine("Already initialized.");
            return false;
        }

        byte[] seed = RandomNumberGenerator.GetBytes(20);
        try
        {
            var account = Uri.EscapeDataString(Environment.MachineName + (admin ? " Admin" : " Standard"));
            var uri = $"otpauth://totp/AgentExecution:{account}?secret={Base32Encoding.ToString(seed)}&issuer=AgentExecution";
            using var data = QRCodeGenerator.GenerateQrCode(uri, QRCodeGenerator.ECCLevel.M);
            using var qr = new AsciiQRCode(data);
            Console.OutputEncoding = new UTF8Encoding(false);
            Console.Error.WriteLine("Scan this QR code with your authenticator.");
            Console.WriteLine(qr.GetGraphicSmall());
            Console.Error.Write("Enter the six-digit code: ");
            if (Console.ReadLine() is not { Length: 6 } code || !code.All(char.IsAsciiDigit) ||
                !new Totp(seed).VerifyTotp(DateTime.UtcNow, code, out long step, Window))
            {
                Console.Error.WriteLine("Verification failed. Discard this entry and run setup again.");
                return false;
            }
            PairingStorage.Create(path, new(seed, step, 0, 0), test);
            Console.Error.WriteLine("Paired. Use the next code for authorization.");
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
        {
            Console.Error.WriteLine($"Cannot save pairing. Discard this entry. {ex.Message}");
            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    public Verifier(string path)
    {
        file = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.Read);
        try
        {
            state = PairingStorage.Read(file);
            totp = new Totp(state.Seed);
        }
        catch
        {
            file.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        file.Dispose();
        if (state != null)
            CryptographicOperations.ZeroMemory(state.Seed);
    }

    public (string? Error, long Retry) Consume(string code)
    {
        lock (gate)
        {
            if (state == null)
                return ("AUTH_UNAVAILABLE", 0);

            var now = DateTimeOffset.UtcNow;
            long seconds = now.ToUnixTimeSeconds();
            if (state.Blocked > seconds)
                return ("RATE_LIMITED", state.Blocked - seconds);

            bool valid = totp.VerifyTotp(now.UtcDateTime, code, out long step, Window)
                && step > state.Consumed;
            int failures = valid ? 0 : state.Failures + 1;
            bool locked = failures >= 5;
            var next = new PairingState(state.Seed, valid ? step : state.Consumed,
                locked ? 0 : failures, locked ? seconds + 60 : 0);
            try
            {
                PairingStorage.Write(file, next);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
            {
                // A partial overwrite makes the stored state uncertain until restart.
                CryptographicOperations.ZeroMemory(state.Seed);
                state = null;
                return ("AUTH_UNAVAILABLE", 0);
            }
            state = next;
            if (locked)
                return ("RATE_LIMITED", 60);
            return (valid ? null : "AUTH_FAILED", 0);
        }
    }
}
