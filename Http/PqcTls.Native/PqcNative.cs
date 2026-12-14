using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace PqcTls.Native;

/// <summary>Initialization of libpqctls.</summary>
public static unsafe class PqcNative
{
    private static readonly Lock InitLock = new();
    private static bool initialized;
    private static string? signatureLibraryDirectory;

    /// <summary>
    /// The directory holding the signature libraries (libpqcsqisign_* and libpqcqruov_*) that libpqctls loads to sign
    /// and verify. Defaults to the first native library directory of the application that has them: the application's
    /// base directory (project builds, RID-specific publishes), or the <c>runtimes/&lt;rid&gt;/native</c> directory the
    /// PqcCrypto.SQISign and PqcCrypto.QRUOV packages put them in for a RID-less build. Set it before the first use of
    /// this library.
    /// </summary>
    public static string? SignatureLibraryDirectory
    {
        get => signatureLibraryDirectory ?? DefaultSignatureLibraryDirectory();
        set
        {
            lock (InitLock)
            {
                if (initialized)
                {
                    throw new InvalidOperationException("libpqctls is already initialized.");
                }
                signatureLibraryDirectory = value;
            }
        }
    }

    /// <inheritdoc cref="SignatureLibraryDirectory"/>
    [Obsolete("Use SignatureLibraryDirectory, which also covers the QR-UOV libraries.")]
    public static string? SQISignLibraryDirectory
    {
        get => SignatureLibraryDirectory;
        set => SignatureLibraryDirectory = value;
    }

    private static string DefaultSignatureLibraryDirectory()
    {
        // Any one signature library: the packages and the build put them all in the same directory.
        string probe = OperatingSystem.IsWindows() ? "pqcsqisign_p324_3.dll"
            : OperatingSystem.IsMacOS() ? "libpqcsqisign_p324_3.dylib"
            : "libpqcsqisign_p324_3.so";

        string baseDirectory = AppContext.BaseDirectory;
        if (File.Exists(Path.Combine(baseDirectory, probe)))
        {
            return baseDirectory;
        }

        // The host lists the native asset directories from the application's .deps.json here, for the current RID.
        if (AppContext.GetData("NATIVE_DLL_SEARCH_DIRECTORIES") is string searchDirectories)
        {
            foreach (string directory in searchDirectories.Split(Path.PathSeparator,
                         StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (File.Exists(Path.Combine(directory, probe)))
                {
                    return directory;
                }
            }
        }

        return baseDirectory;
    }

    /// <summary>Loads and initializes libpqctls; called by every entry point of this library.</summary>
    public static void EnsureInitialized()
    {
        if (Volatile.Read(ref initialized))
        {
            return;
        }
        lock (InitLock)
        {
            if (initialized)
            {
                return;
            }
            var directory = Encoding.UTF8.GetBytes(SignatureLibraryDirectory ?? "");
            fixed (byte* p = directory)
            {
                Check(Interop.Init(p, (nuint)directory.Length));
            }
            Volatile.Write(ref initialized, true);
        }
    }

    internal static void Check(int status)
    {
        if (status < 0)
        {
            throw new PqcTlsException((PqcTlsError)status, 0, LastError());
        }
    }

    internal static string LastError()
    {
        nuint length = Interop.LastError(null, 0);
        if (length == 0)
        {
            return "unknown error";
        }
        var buffer = new byte[(int)length];
        fixed (byte* p = buffer)
        {
            Interop.LastError(p, length);
        }
        return Encoding.UTF8.GetString(buffer);
    }
}

/// <summary>Statuses of libpqctls operations.</summary>
public enum PqcTlsError
{
    IO = -1,
    /// <summary>Cancelled by a local abort, close or dispose.</summary>
    Aborted = -2,
    /// <summary>Handshake, certificate validation or policy failure.</summary>
    Tls = -3,
    /// <summary>The listener or connection is closed (for QUIC, <see cref="PqcTlsException.ApplicationErrorCode"/> is the peer's code).</summary>
    Closed = -4,
    /// <summary>The peer reset the stream or stopped reading it (<see cref="PqcTlsException.ApplicationErrorCode"/>).</summary>
    Reset = -5,
    InvalidArgument = -6,
    Timeout = -7,
    /// <summary>HTTP protocol error, or the server lacks the required HTTP version.</summary>
    Protocol = -8,
    /// <summary>The connection could not be established.</summary>
    Connect = -9,
    Internal = -10,
}

public sealed class PqcTlsException(PqcTlsError error, long applicationErrorCode, string message) : IOException(message)
{
    public PqcTlsError Error { get; } = error;

    /// <summary>The peer's application error code, for <see cref="PqcTlsError.Reset"/> and <see cref="PqcTlsError.Closed"/>.</summary>
    public long ApplicationErrorCode { get; } = applicationErrorCode;
}

/// <summary>The outcome of one asynchronous native operation.</summary>
internal readonly record struct NativeResult(long Status, ulong Aux, nint Handle, byte[]? Data)
{
    public PqcTlsException ToException() =>
        new((PqcTlsError)Status, unchecked((long)Aux), Data is null ? $"pqctls error {Status}" : Encoding.UTF8.GetString(Data));

    public NativeResult ThrowIfFailed() => Status < 0 ? throw ToException() : this;
}

/// <summary>
/// One asynchronous native call: a GCHandle to this object is the callback context, released by the callback.
/// If the awaiter gives up (cancellation), a handle delivered afterwards is released with <c>orphanRelease</c>.
/// </summary>
internal sealed unsafe class NativeOperation
{
    private readonly TaskCompletionSource<NativeResult> completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Action<nint>? orphanRelease;
    private GCHandle self;

    private NativeOperation(Action<nint>? orphanRelease)
    {
        this.orphanRelease = orphanRelease;
        self = GCHandle.Alloc(this);
    }

    internal static delegate* unmanaged<nint, long, ulong, nint, byte*, nuint, void> Callback => &OnComplete;

    /// <summary>Starts an operation: <paramref name="start"/> receives the callback context and makes the native call.</summary>
    public static Task<NativeResult> Start(Action<nint> start, CancellationToken cancellationToken = default, Action<nint>? orphanRelease = null)
    {
        PqcNative.EnsureInitialized();
        var operation = new NativeOperation(orphanRelease);
        try
        {
            start(GCHandle.ToIntPtr(operation.self));
        }
        catch
        {
            // The native side never saw the context.
            operation.self.Free();
            throw;
        }
        if (cancellationToken.CanBeCanceled && !operation.completion.Task.IsCompleted)
        {
            var registration = cancellationToken.UnsafeRegister(
                static (state, token) => ((NativeOperation)state!).completion.TrySetCanceled(token), operation);
            operation.completion.Task.ContinueWith(static (_, r) => ((CancellationTokenRegistration)r!).Dispose(), registration,
                TaskContinuationOptions.ExecuteSynchronously);
        }
        return operation.completion.Task;
    }

    [UnmanagedCallersOnly]
    private static void OnComplete(nint context, long status, ulong aux, nint handle, byte* data, nuint length)
    {
        var gc = GCHandle.FromIntPtr(context);
        var operation = (NativeOperation)gc.Target!;
        gc.Free();
        var bytes = length == 0 ? null : new ReadOnlySpan<byte>(data, checked((int)length)).ToArray();
        if (!operation.completion.TrySetResult(new NativeResult(status, aux, handle, bytes)) && handle != 0)
        {
            operation.orphanRelease?.Invoke(handle);
        }
    }
}

internal static class TaskExtensions
{
    /// <summary>Awaits a native result, throwing <see cref="PqcTlsException"/> on failure.</summary>
    public static async ValueTask<NativeResult> Checked(this Task<NativeResult> task) => (await task.ConfigureAwait(false)).ThrowIfFailed();
}
