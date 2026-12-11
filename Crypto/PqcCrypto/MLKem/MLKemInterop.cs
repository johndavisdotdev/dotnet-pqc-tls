using System.Runtime.InteropServices;

namespace PqcCrypto;

/// <summary>The libpqcmlkem C ABI (native/mlkem/include/pqcmlkem.h): ML-KEM (FIPS 203), built from Rust.</summary>
/// <remarks>Stateless: buffer lengths follow from the parameter set (512, 768 or 1024), and the caller supplies all randomness.</remarks>
internal static unsafe partial class MLKemInterop
{
    private const string Library = "pqcmlkem";

    public const int Ok = 0;
    public const int ArgumentError = -1;
    public const int InvalidKey = -2;

    [LibraryImport(Library, EntryPoint = "pqc_mlkem_sizes")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.SafeDirectories)]
    public static partial int Sizes(uint parameterSet, nuint* encapsulationKeyBytes, nuint* decapsulationKeyBytes, nuint* ciphertextBytes);

    [LibraryImport(Library, EntryPoint = "pqc_mlkem_keypair_from_seed")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.SafeDirectories)]
    public static partial int KeyPairFromSeed(uint parameterSet, byte* seed, byte* encapsulationKey, byte* decapsulationKey);

    [LibraryImport(Library, EntryPoint = "pqc_mlkem_check_decapsulation_key")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.SafeDirectories)]
    public static partial int CheckDecapsulationKey(uint parameterSet, byte* decapsulationKey, byte* encapsulationKey);

    [LibraryImport(Library, EntryPoint = "pqc_mlkem_check_encapsulation_key")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.SafeDirectories)]
    public static partial int CheckEncapsulationKey(uint parameterSet, byte* encapsulationKey);

    [LibraryImport(Library, EntryPoint = "pqc_mlkem_encapsulate")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.SafeDirectories)]
    public static partial int Encapsulate(uint parameterSet, byte* encapsulationKey, byte* message, byte* ciphertext, byte* sharedSecret);

    [LibraryImport(Library, EntryPoint = "pqc_mlkem_decapsulate")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.SafeDirectories)]
    public static partial int Decapsulate(uint parameterSet, byte* decapsulationKey, byte* ciphertext, byte* sharedSecret);
}
