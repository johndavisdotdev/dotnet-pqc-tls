using System.Formats.Asn1;
using System.Security.Cryptography;

namespace PqcCrypto.Tests;

/// <summary>PqcMLKem, the native (Rust) ML-KEM used on every platform: encodings, input checks and interoperability.</summary>
public class PqcMLKemTests
{
    public static TheoryData<string> Algorithms => ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];

    private static MLKemAlgorithm Kem(string name) => name switch
    {
        "ML-KEM-512" => MLKemAlgorithm.MLKem512,
        "ML-KEM-768" => MLKemAlgorithm.MLKem768,
        _ => MLKemAlgorithm.MLKem1024,
    };

    private static byte[] PrivateKeyField(byte[] pkcs8) => new AsnReader(pkcs8, AsnEncodingRules.DER).ReadSequence()
        .Also(r => r.ReadInteger()).Also(r => r.ReadSequence()).ReadOctetString();

    /// <summary>A PKCS#8 PrivateKeyInfo around an encoded ML-KEM-PrivateKey.</summary>
    private static byte[] Pkcs8(MLKemAlgorithm algorithm, Action<AsnWriter> privateKey)
    {
        var inner = new AsnWriter(AsnEncodingRules.DER);
        privateKey(inner);
        var outer = new AsnWriter(AsnEncodingRules.DER);
        using (outer.PushSequence())
        {
            outer.WriteInteger(0);
            using (outer.PushSequence())
            {
                outer.WriteObjectIdentifier(PqcAlgorithms.GetOid(algorithm));
            }

            outer.WriteOctetString(inner.Encode());
        }

        return outer.Encode();
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Round_Trips_And_Reports_FIPS_203_Sizes(string name)
    {
        var algorithm = Kem(name);
        using var key = PqcMLKem.GenerateKey(algorithm);
        Assert.Equal(algorithm, key.Algorithm);
        Assert.True(key.HasPrivateSeed);
        Assert.Equal(algorithm.EncapsulationKeySizeInBytes, key.ExportEncapsulationKey().Length);
        Assert.Equal(algorithm.DecapsulationKeySizeInBytes, key.ExportDecapsulationKey().Length);
        Assert.Equal(64, key.ExportPrivateSeed().Length);

        key.Encapsulate(out byte[] ciphertext, out byte[] secret);
        Assert.Equal(algorithm.CiphertextSizeInBytes, ciphertext.Length);
        Assert.Equal(32, secret.Length);
        Assert.Equal(secret, key.Decapsulate(ciphertext));

        // Encapsulation is randomised.
        key.Encapsulate(out byte[] ciphertext2, out byte[] secret2);
        Assert.NotEqual(ciphertext, ciphertext2);
        Assert.NotEqual(secret, secret2);
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Seed_Determines_The_Key_And_Every_Import_Agrees(string name)
    {
        var algorithm = Kem(name);
        using var key = PqcMLKem.GenerateKey(algorithm);
        key.Encapsulate(out byte[] ciphertext, out byte[] secret);

        using var fromSeed = PqcMLKem.ImportPrivateSeed(algorithm, key.ExportPrivateSeed());
        Assert.Equal(key.ExportDecapsulationKey(), fromSeed.ExportDecapsulationKey());
        Assert.Equal(secret, fromSeed.Decapsulate(ciphertext));

        using var fromExpanded = PqcMLKem.ImportDecapsulationKey(algorithm, key.ExportDecapsulationKey());
        Assert.False(fromExpanded.HasPrivateSeed);
        Assert.Equal(key.ExportEncapsulationKey(), fromExpanded.ExportEncapsulationKey());
        Assert.Equal(secret, fromExpanded.Decapsulate(ciphertext));
        Assert.Throws<CryptographicException>(() => fromExpanded.ExportPrivateSeed());

        using var publicOnly = PqcMLKem.ImportEncapsulationKey(algorithm, key.ExportEncapsulationKey());
        Assert.False(publicOnly.HasDecapsulationKey);
        publicOnly.Encapsulate(out byte[] c2, out byte[] s2);
        Assert.Equal(s2, key.Decapsulate(c2));
        Assert.Throws<CryptographicException>(() => publicOnly.Decapsulate(c2));
        Assert.Throws<CryptographicException>(() => publicOnly.ExportDecapsulationKey());
        Assert.Throws<CryptographicException>(() => publicOnly.ExportPkcs8PrivateKey());
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Pkcs8_Uses_The_Seed_Form_And_Reads_All_Three_RFC_9935_Forms(string name)
    {
        var algorithm = Kem(name);
        using var key = PqcMLKem.GenerateKey(algorithm);
        byte[] seed = key.ExportPrivateSeed();
        byte[] expanded = key.ExportDecapsulationKey();
        key.Encapsulate(out byte[] ciphertext, out byte[] secret);

        // seed [0] IMPLICIT OCTET STRING, as exported.
        byte[] exported = key.ExportPkcs8PrivateKey();
        var field = new AsnReader(PrivateKeyField(exported), AsnEncodingRules.DER);
        Assert.Equal(seed, field.ReadOctetString(new Asn1Tag(TagClass.ContextSpecific, 0)));

        byte[] seedForm = Pkcs8(algorithm, w => w.WriteOctetString(seed, new Asn1Tag(TagClass.ContextSpecific, 0)));
        Assert.Equal(exported, seedForm);
        byte[] expandedForm = Pkcs8(algorithm, w => w.WriteOctetString(expanded));
        byte[] bothForm = Pkcs8(algorithm, w =>
        {
            using (w.PushSequence())
            {
                w.WriteOctetString(seed);
                w.WriteOctetString(expanded);
            }
        });

        foreach (byte[] form in new[] { seedForm, expandedForm, bothForm })
        {
            using var imported = PqcMLKem.ImportPkcs8PrivateKey(form);
            Assert.Equal(secret, imported.Decapsulate(ciphertext));
        }

        // An expanded-only key exports the expanded form.
        using var fromExpanded = PqcMLKem.ImportPkcs8PrivateKey(expandedForm);
        Assert.Equal(expandedForm, fromExpanded.ExportPkcs8PrivateKey());

        // Encrypted PKCS#8 (implemented by the MLKem base class over our PKCS#8).
        var pbe = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000);
        using var decrypted = PqcPrivateKey.ImportEncryptedPkcs8PrivateKey("pw", key.ExportEncryptedPkcs8PrivateKey("pw", pbe));
        Assert.Equal(secret, decrypted.Decapsulate(ciphertext));
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Inconsistent_Or_Malformed_Private_Keys_Are_Rejected(string name)
    {
        var algorithm = Kem(name);
        using var key = PqcMLKem.GenerateKey(algorithm);
        using var other = PqcMLKem.GenerateKey(algorithm);

        // both: the seed and the expanded key of different keys.
        byte[] mismatched = Pkcs8(algorithm, w =>
        {
            using (w.PushSequence())
            {
                w.WriteOctetString(key.ExportPrivateSeed());
                w.WriteOctetString(other.ExportDecapsulationKey());
            }
        });
        Assert.Throws<CryptographicException>(() => PqcMLKem.ImportPkcs8PrivateKey(mismatched));

        // FIPS 203 section 7.3: the embedded H(ek) must match (dk = dk_pke || ek || H(ek) || z).
        byte[] corrupt = key.ExportDecapsulationKey();
        corrupt[^64] ^= 1;
        Assert.Throws<CryptographicException>(() => PqcMLKem.ImportDecapsulationKey(algorithm, corrupt));
        Assert.Throws<CryptographicException>(() => PqcMLKem.ImportPkcs8PrivateKey(Pkcs8(algorithm, w => w.WriteOctetString(corrupt))));

        Assert.Throws<CryptographicException>(() => PqcMLKem.ImportPrivateSeed(algorithm, new byte[63]));
        // Trailing data after the seed.
        Assert.Throws<CryptographicException>(() => PqcMLKem.ImportPkcs8PrivateKey(Pkcs8(algorithm, w =>
        {
            w.WriteOctetString(new byte[64], new Asn1Tag(TagClass.ContextSpecific, 0));
            w.WriteNull();
        })));
        Assert.Throws<CryptographicException>(() => PqcMLKem.ImportPkcs8PrivateKey(Pkcs8(algorithm, w => w.WriteInteger(5))));
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Public_Key_Encodings_Are_Checked(string name)
    {
        var algorithm = Kem(name);
        using var key = PqcMLKem.GenerateKey(algorithm);
        byte[] spki = key.ExportSubjectPublicKeyInfo();
        using var imported = PqcMLKem.ImportSubjectPublicKeyInfo(spki);
        Assert.Equal(key.ExportEncapsulationKey(), imported.ExportEncapsulationKey());

        // FIPS 203 section 7.2 modulus check: the first 12-bit coefficient becomes 0xFFF >= q = 3329.
        byte[] unreduced = key.ExportEncapsulationKey();
        unreduced[0] = 0xFF;
        unreduced[1] |= 0x0F;
        Assert.Throws<CryptographicException>(() => PqcMLKem.ImportEncapsulationKey(algorithm, unreduced));
        Assert.Throws<CryptographicException>(() => PqcMLKem.ImportEncapsulationKey(algorithm, unreduced.AsSpan(1)));
        Assert.Throws<CryptographicException>(() => PqcPublicKey.ImportSubjectPublicKeyInfo(Spki(algorithm, unreduced)));

        // Parameters must be absent.
        var withParameters = new AsnWriter(AsnEncodingRules.DER);
        using (withParameters.PushSequence())
        {
            using (withParameters.PushSequence())
            {
                withParameters.WriteObjectIdentifier(PqcAlgorithms.GetOid(algorithm));
                withParameters.WriteNull();
            }

            withParameters.WriteBitString(key.ExportEncapsulationKey());
        }

        Assert.Throws<CryptographicException>(() => PqcMLKem.ImportSubjectPublicKeyInfo(withParameters.Encode()));
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Tampered_Ciphertext_Gives_An_Unrelated_Secret(string name)
    {
        using var key = PqcMLKem.GenerateKey(Kem(name));
        key.Encapsulate(out byte[] ciphertext, out byte[] secret);
        ciphertext[^1] ^= 0x80;
        byte[] rejected = key.Decapsulate(ciphertext);
        Assert.NotEqual(secret, rejected);
        Assert.Equal(rejected, key.Decapsulate(ciphertext));
    }

    [Fact]
    public void Disposed_Key_Cannot_Be_Used()
    {
        var key = PqcMLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        key.Encapsulate(out byte[] ciphertext, out _);
        key.Dispose();
        Assert.Throws<ObjectDisposedException>(() => key.Decapsulate(ciphertext));
        Assert.Throws<ObjectDisposedException>(() => key.ExportPrivateSeed());
    }

    /// <summary>Interoperates with the platform's ML-KEM where it exists (Windows, Linux with OpenSSL 3.5+; never Apple).</summary>
    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Interoperates_With_The_Platform_MLKem(string name)
    {
        Assert.SkipUnless(MLKem.IsSupported, "The platform has no ML-KEM to compare with.");
        var algorithm = Kem(name);

        using var ours = PqcMLKem.GenerateKey(algorithm);
        using var platform = MLKem.ImportPkcs8PrivateKey(ours.ExportPkcs8PrivateKey());
        Assert.Equal(ours.ExportDecapsulationKey(), platform.ExportDecapsulationKey());
        ours.Encapsulate(out byte[] c1, out byte[] s1);
        Assert.Equal(s1, platform.Decapsulate(c1));
        platform.Encapsulate(out byte[] c2, out byte[] s2);
        Assert.Equal(s2, ours.Decapsulate(c2));

        using var platformKey = MLKem.GenerateKey(algorithm);
        using var imported = PqcMLKem.ImportPkcs8PrivateKey(platformKey.ExportPkcs8PrivateKey());
        Assert.Equal(platformKey.ExportEncapsulationKey(), imported.ExportEncapsulationKey());
    }

    private static byte[] Spki(MLKemAlgorithm algorithm, byte[] key)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            using (w.PushSequence())
            {
                w.WriteObjectIdentifier(PqcAlgorithms.GetOid(algorithm));
            }

            w.WriteBitString(key);
        }

        return w.Encode();
    }
}

internal static class AsnTestExtensions
{
    public static T Also<T>(this T value, Action<T> action)
    {
        action(value);
        return value;
    }
}
