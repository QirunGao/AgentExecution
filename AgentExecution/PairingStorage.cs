using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;

internal record PairingState(byte[] Seed, long Consumed, int Failures, long Blocked);

internal static class PairingStorage
{
    // 20-byte TOTP seed followed by three little-endian counters.
    private const int PayloadSize = 40;

    public static PairingState Read(FileStream file)
    {
        var encrypted = new byte[file.Length];
        file.ReadExactly(encrypted);
        var data = ProtectedData.Unprotect(encrypted, null, DataProtectionScope.LocalMachine);
        try
        {
            if (data.Length != PayloadSize)
                throw new InvalidDataException("Invalid pairing file.");
            return new(data[..20], BinaryPrimitives.ReadInt64LittleEndian(data.AsSpan(20)),
                BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(28)),
                BinaryPrimitives.ReadInt64LittleEndian(data.AsSpan(32)));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(data);
        }
    }

    public static void Write(FileStream file, PairingState state)
    {
        var data = new byte[PayloadSize];
        state.Seed.CopyTo(data, 0);
        BinaryPrimitives.WriteInt64LittleEndian(data.AsSpan(20), state.Consumed);
        BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(28), state.Failures);
        BinaryPrimitives.WriteInt64LittleEndian(data.AsSpan(32), state.Blocked);
        byte[] encrypted;
        try
        {
            encrypted = ProtectedData.Protect(data, null, DataProtectionScope.LocalMachine);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(data);
        }
        file.Position = 0;
        file.Write(encrypted);
        file.SetLength(encrypted.Length);
        file.Flush(flushToDisk: true);
    }

    public static void Create(string path, PairingState state, bool test)
    {
        using (var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write))
            Write(stream, state);
        if (!test)
        {
            var owner = new FileSecurity();
            owner.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            new FileInfo(path).SetAccessControl(owner);
        }
    }

    public static void Validate(string path, SecurityIdentifier service, bool enrolling)
    {
        var file = new FileInfo(path);
        var directory = file.Directory!;
        for (var parent = directory; parent != null; parent = parent.Parent)
        {
            if ((File.GetAttributes(parent.FullName) & FileAttributes.ReparsePoint) != 0)
                throw new UnauthorizedAccessException($"Unexpected pairing link: {parent}");
        }
        var acl = directory.GetAccessControl();
        if (!acl.AreAccessRulesProtected)
            throw new UnauthorizedAccessException("Unexpected pairing directory inheritance.");
        CheckPermissions(acl, service);
        if (enrolling)
            return; // Enrollment only creates a new file.
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new UnauthorizedAccessException($"Unexpected pairing link: {file}");
        CheckPermissions(file.GetAccessControl(), service);
    }

    private static void CheckPermissions(FileSystemSecurity acl, SecurityIdentifier service)
    {
        bool Trusted(SecurityIdentifier sid) => sid == service ||
            sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
            sid.IsWellKnown(WellKnownSidType.LocalSystemSid);

        if (acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !Trusted(owner))
            throw new UnauthorizedAccessException("Unexpected pairing owner.");

        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType == AccessControlType.Allow && !Trusted((SecurityIdentifier)rule.IdentityReference))
                throw new UnauthorizedAccessException("Unexpected pairing access rule.");
        }
    }
}
