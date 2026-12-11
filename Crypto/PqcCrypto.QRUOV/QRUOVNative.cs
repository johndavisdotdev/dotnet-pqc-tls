using System.Runtime.InteropServices;
using System.Security.Cryptography;
using PqcCrypto.SQISign;

namespace PqcCrypto.QRUOV;

/// <summary>
/// Binding to one per-level native library (pqcqruov_&lt;parameter set&gt;). Each library exports the same
/// pqc_qruov_* entry points, so they are resolved by function pointer instead of DllImport.
/// </summary>
/// <remarks>
/// QR-UOV keeps its working matrices on the stack: about 550 KB at level V, 380 KB at level III. The default .NET
/// thread stack (1.5 MB on Linux) is enough; threads created with a smaller stack are not.
/// </remarks>
internal sealed unsafe class QRUOVNative
{
    private static readonly QRUOVNative?[] Instances = new QRUOVNative?[6];
    private static readonly Lock InstanceLock = new();

    private readonly delegate* unmanaged<byte*, byte*, delegate* unmanaged<nint, byte*, ulong, int>, nint, int> keypair;
    private readonly delegate* unmanaged<byte*, byte*, int> publicKey;
    private readonly delegate* unmanaged<byte*, ulong*, byte*, ulong, byte*, delegate* unmanaged<nint, byte*, ulong, int>, nint, int> sign;
    private readonly delegate* unmanaged<byte*, ulong, byte*, ulong, byte*, int> verify;

    private QRUOVNative(QRUOVLevel level, nint library)
    {
        Level = level;
        keypair = (delegate* unmanaged<byte*, byte*, delegate* unmanaged<nint, byte*, ulong, int>, nint, int>)
            NativeLibrary.GetExport(library, "pqc_qruov_keypair");
        publicKey = (delegate* unmanaged<byte*, byte*, int>)NativeLibrary.GetExport(library, "pqc_qruov_public_key");
        sign = (delegate* unmanaged<byte*, ulong*, byte*, ulong, byte*, delegate* unmanaged<nint, byte*, ulong, int>, nint, int>)
            NativeLibrary.GetExport(library, "pqc_qruov_sign");
        verify = (delegate* unmanaged<byte*, ulong, byte*, ulong, byte*, int>)
            NativeLibrary.GetExport(library, "pqc_qruov_verify");

        PublicKeyBytes = ((delegate* unmanaged<int>)NativeLibrary.GetExport(library, "pqc_qruov_public_key_bytes"))();
        SecretKeyBytes = ((delegate* unmanaged<int>)NativeLibrary.GetExport(library, "pqc_qruov_secret_key_bytes"))();
        SignatureBytes = ((delegate* unmanaged<int>)NativeLibrary.GetExport(library, "pqc_qruov_signature_bytes"))();
        AlgorithmName = Marshal.PtrToStringUTF8(
            ((delegate* unmanaged<nint>)NativeLibrary.GetExport(library, "pqc_qruov_algorithm_name"))()) ?? "";
    }

    public QRUOVLevel Level { get; }
    public int PublicKeyBytes { get; }
    public int SecretKeyBytes { get; }
    public int SignatureBytes { get; }

    /// <summary>The upstream parameter-set name, e.g. "qruov1q127l10v540m60shake".</summary>
    public string AlgorithmName { get; }

    public static QRUOVNative Get(QRUOVLevel level)
    {
        int index = (int)level;
        if (index is < 0 or >= 6 || !Enum.IsDefined(level))
        {
            throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown QR-UOV level.");
        }

        var existing = Volatile.Read(ref Instances[index]);
        if (existing is not null)
        {
            return existing;
        }

        lock (InstanceLock)
        {
            existing = Instances[index];
            if (existing is null)
            {
                string libraryName = "pqcqruov_" + QRUOVParameters.ParameterSetName(level);
                nint handle;
                try
                {
                    handle = NativeLibrary.Load(libraryName, typeof(QRUOVNative).Assembly, DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.SafeDirectories);
                }
                catch (DllNotFoundException ex)
                {
                    throw new DllNotFoundException(
                        $"Could not load the QR-UOV native library '{libraryName}' for {level}. " +
                        "Build it with CMake (see PqcCrypto.QRUOV/native/CMakeLists.txt) and place it next to the application.", ex);
                }

                existing = new QRUOVNative(level, handle);
                Volatile.Write(ref Instances[index], existing);
            }

            return existing;
        }
    }

    public void GenerateKeyPair(Span<byte> publicKey, Span<byte> secretKey, IRandom random)
    {
        if (publicKey.Length != PublicKeyBytes || secretKey.Length != SecretKeyBytes)
        {
            throw new ArgumentException("Key buffers have the wrong size for this parameter set.");
        }

        var state = new RandomState(random);
        var handle = GCHandle.Alloc(state);
        try
        {
            int ret;
            fixed (byte* pk = publicKey)
            fixed (byte* sk = secretKey)
            {
                ret = keypair(pk, sk, &RandomCallback, GCHandle.ToIntPtr(handle));
            }

            state.ThrowIfFailed();
            if (ret != 0)
            {
                CryptographicOperations.ZeroMemory(secretKey);
                throw new CryptographicException($"QR-UOV key generation failed (status {ret}).");
            }
        }
        finally
        {
            handle.Free();
        }
    }

    /// <summary>Computes the public key of <paramref name="secretKey"/> (a deterministic key generation).</summary>
    public void DerivePublicKey(ReadOnlySpan<byte> secretKey, Span<byte> destination)
    {
        if (secretKey.Length != SecretKeyBytes || destination.Length != PublicKeyBytes)
        {
            throw new ArgumentException("Key buffers have the wrong size for this parameter set.");
        }

        fixed (byte* sk = secretKey)
        fixed (byte* pk = destination)
        {
            if (publicKey(pk, sk) != 0)
            {
                throw new CryptographicException("QR-UOV public key computation failed.");
            }
        }
    }

    public int Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> secretKey, Span<byte> signature, IRandom random)
    {
        if (secretKey.Length != SecretKeyBytes)
        {
            throw new ArgumentException("Secret key has the wrong size for this parameter set.", nameof(secretKey));
        }

        if (signature.Length < SignatureBytes)
        {
            throw new ArgumentException("Destination is too small for a signature.", nameof(signature));
        }

        var state = new RandomState(random);
        var handle = GCHandle.Alloc(state);
        try
        {
            ulong siglen = 0;
            int ret;
            // fixed on an empty span yields null; the native code accepts (NULL, 0).
            fixed (byte* m = message)
            fixed (byte* sk = secretKey)
            fixed (byte* sig = signature)
            {
                ret = sign(sig, &siglen, m, (ulong)message.Length, sk, &RandomCallback, GCHandle.ToIntPtr(handle));
            }

            state.ThrowIfFailed();
            if (ret != 0 || siglen != (ulong)SignatureBytes)
            {
                CryptographicOperations.ZeroMemory(signature);
                throw new CryptographicException($"QR-UOV signing failed (status {ret}).");
            }

            return SignatureBytes;
        }
        finally
        {
            handle.Free();
        }
    }

    public bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey)
    {
        if (publicKey.Length != PublicKeyBytes || signature.Length != SignatureBytes)
        {
            return false;
        }

        fixed (byte* m = message)
        fixed (byte* sig = signature)
        fixed (byte* pk = publicKey)
        {
            return verify(sig, (ulong)signature.Length, m, (ulong)message.Length, pk) == 0;
        }
    }

    /// <summary>Called by native code (on the calling thread, during keypair/sign) whenever it needs entropy.</summary>
    [UnmanagedCallersOnly]
    private static int RandomCallback(nint context, byte* buffer, ulong length)
    {
        RandomState? state = null;
        try
        {
            state = (RandomState)GCHandle.FromIntPtr(context).Target!;
            while (length > 0)
            {
                int chunk = (int)Math.Min(length, int.MaxValue);
                state.Random.GenerateRandomBytes(new Span<byte>(buffer, chunk));
                buffer += chunk;
                length -= (ulong)chunk;
            }

            return 0;
        }
        catch (Exception ex)
        {
            // Never let a managed exception unwind through native frames. Record it and make the native RNG fail,
            // which aborts the operation; the managed caller rethrows it afterwards.
            if (state is not null)
            {
                state.Failure ??= ex;
            }

            return -1;
        }
    }

    private sealed class RandomState(IRandom random)
    {
        public IRandom Random { get; } = random;
        public Exception? Failure { get; set; }

        public void ThrowIfFailed()
        {
            if (Failure is not null)
            {
                throw new CryptographicException("The random number generator failed.", Failure);
            }
        }
    }
}
