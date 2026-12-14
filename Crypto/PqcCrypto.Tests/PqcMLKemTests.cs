using System.Formats.Asn1;
using System.Security.Cryptography;

namespace PqcCrypto.Tests;

/// <summary>PqcMLKem, the native (Rust) ML-KEM used on every platform: encodings, input checks and interoperability.</summary>
public class PqcMLKemTests
{
    public static IEnumerable<string> Algorithms() => ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];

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

    [Test]
    [MethodDataSource(nameof(Algorithms))]
    public async Task Round_Trips_And_Reports_FIPS_203_Sizes(string name)
    {
        var algorithm = Kem(name);
        using var key = PqcMLKem.GenerateKey(algorithm);
        await Assert.That(key.Algorithm).IsEqualTo(algorithm);
        await Assert.That(key.HasPrivateSeed).IsTrue();
        await Assert.That(key.ExportEncapsulationKey().Length).IsEqualTo(algorithm.EncapsulationKeySizeInBytes);
        await Assert.That(key.ExportDecapsulationKey().Length).IsEqualTo(algorithm.DecapsulationKeySizeInBytes);
        await Assert.That(key.ExportPrivateSeed().Length).IsEqualTo(64);

        key.Encapsulate(out byte[] ciphertext, out byte[] secret);
        await Assert.That(ciphertext.Length).IsEqualTo(algorithm.CiphertextSizeInBytes);
        await Assert.That(secret.Length).IsEqualTo(32);
        await Assert.That(key.Decapsulate(ciphertext)).IsEquivalentTo(secret, CollectionOrdering.Matching);

        // Encapsulation is randomised.
        key.Encapsulate(out byte[] ciphertext2, out byte[] secret2);
        await Assert.That(ciphertext2).IsNotEquivalentTo(ciphertext, CollectionOrdering.Matching);
        await Assert.That(secret2).IsNotEquivalentTo(secret, CollectionOrdering.Matching);
    }

    [Test]
    [MethodDataSource(nameof(Algorithms))]
    public async Task Seed_Determines_The_Key_And_Every_Import_Agrees(string name)
    {
        var algorithm = Kem(name);
        using var key = PqcMLKem.GenerateKey(algorithm);
        key.Encapsulate(out byte[] ciphertext, out byte[] secret);

        using var fromSeed = PqcMLKem.ImportPrivateSeed(algorithm, key.ExportPrivateSeed());
        await Assert.That(fromSeed.ExportDecapsulationKey()).IsEquivalentTo(key.ExportDecapsulationKey(), CollectionOrdering.Matching);
        await Assert.That(fromSeed.Decapsulate(ciphertext)).IsEquivalentTo(secret, CollectionOrdering.Matching);

        using var fromExpanded = PqcMLKem.ImportDecapsulationKey(algorithm, key.ExportDecapsulationKey());
        await Assert.That(fromExpanded.HasPrivateSeed).IsFalse();
        await Assert.That(fromExpanded.ExportEncapsulationKey()).IsEquivalentTo(key.ExportEncapsulationKey(), CollectionOrdering.Matching);
        await Assert.That(fromExpanded.Decapsulate(ciphertext)).IsEquivalentTo(secret, CollectionOrdering.Matching);
        Assert.ThrowsExactly<CryptographicException>(() => fromExpanded.ExportPrivateSeed());

        using var publicOnly = PqcMLKem.ImportEncapsulationKey(algorithm, key.ExportEncapsulationKey());
        await Assert.That(publicOnly.HasDecapsulationKey).IsFalse();
        publicOnly.Encapsulate(out byte[] c2, out byte[] s2);
        await Assert.That(key.Decapsulate(c2)).IsEquivalentTo(s2, CollectionOrdering.Matching);
        Assert.ThrowsExactly<CryptographicException>(() => publicOnly.Decapsulate(c2));
        Assert.ThrowsExactly<CryptographicException>(() => publicOnly.ExportDecapsulationKey());
        Assert.ThrowsExactly<CryptographicException>(() => publicOnly.ExportPkcs8PrivateKey());
    }

    [Test]
    [MethodDataSource(nameof(Algorithms))]
    public async Task Pkcs8_Uses_The_Seed_Form_And_Reads_All_Three_RFC_9935_Forms(string name)
    {
        var algorithm = Kem(name);
        using var key = PqcMLKem.GenerateKey(algorithm);
        byte[] seed = key.ExportPrivateSeed();
        byte[] expanded = key.ExportDecapsulationKey();
        key.Encapsulate(out byte[] ciphertext, out byte[] secret);

        // seed [0] IMPLICIT OCTET STRING, as exported.
        byte[] exported = key.ExportPkcs8PrivateKey();
        var field = new AsnReader(PrivateKeyField(exported), AsnEncodingRules.DER);
        await Assert.That(field.ReadOctetString(new Asn1Tag(TagClass.ContextSpecific, 0))).IsEquivalentTo(seed, CollectionOrdering.Matching);

        byte[] seedForm = Pkcs8(algorithm, w => w.WriteOctetString(seed, new Asn1Tag(TagClass.ContextSpecific, 0)));
        await Assert.That(seedForm).IsEquivalentTo(exported, CollectionOrdering.Matching);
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
            await Assert.That(imported.Decapsulate(ciphertext)).IsEquivalentTo(secret, CollectionOrdering.Matching);
        }

        // An expanded-only key exports the expanded form.
        using var fromExpanded = PqcMLKem.ImportPkcs8PrivateKey(expandedForm);
        await Assert.That(fromExpanded.ExportPkcs8PrivateKey()).IsEquivalentTo(expandedForm, CollectionOrdering.Matching);

        // Encrypted PKCS#8 (implemented by the MLKem base class over our PKCS#8).
        var pbe = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000);
        using var decrypted = PqcPrivateKey.ImportEncryptedPkcs8PrivateKey("pw", key.ExportEncryptedPkcs8PrivateKey("pw", pbe));
        await Assert.That(decrypted.Decapsulate(ciphertext)).IsEquivalentTo(secret, CollectionOrdering.Matching);
    }

    [Test]
    [MethodDataSource(nameof(Algorithms))]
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
        Assert.ThrowsExactly<CryptographicException>(() => PqcMLKem.ImportPkcs8PrivateKey(mismatched));

        // FIPS 203 section 7.3: the embedded H(ek) must match (dk = dk_pke || ek || H(ek) || z).
        byte[] corrupt = key.ExportDecapsulationKey();
        corrupt[^64] ^= 1;
        Assert.ThrowsExactly<CryptographicException>(() => PqcMLKem.ImportDecapsulationKey(algorithm, corrupt));
        Assert.ThrowsExactly<CryptographicException>(() => PqcMLKem.ImportPkcs8PrivateKey(Pkcs8(algorithm, w => w.WriteOctetString(corrupt))));

        Assert.ThrowsExactly<CryptographicException>(() => PqcMLKem.ImportPrivateSeed(algorithm, new byte[63]));
        // Trailing data after the seed.
        Assert.ThrowsExactly<CryptographicException>(() => PqcMLKem.ImportPkcs8PrivateKey(Pkcs8(algorithm, w =>
        {
            w.WriteOctetString(new byte[64], new Asn1Tag(TagClass.ContextSpecific, 0));
            w.WriteNull();
        })));
        Assert.ThrowsExactly<CryptographicException>(() => PqcMLKem.ImportPkcs8PrivateKey(Pkcs8(algorithm, w => w.WriteInteger(5))));
    }

    [Test]
    [MethodDataSource(nameof(Algorithms))]
    public async Task Public_Key_Encodings_Are_Checked(string name)
    {
        var algorithm = Kem(name);
        using var key = PqcMLKem.GenerateKey(algorithm);
        byte[] spki = key.ExportSubjectPublicKeyInfo();
        using var imported = PqcMLKem.ImportSubjectPublicKeyInfo(spki);
        await Assert.That(imported.ExportEncapsulationKey()).IsEquivalentTo(key.ExportEncapsulationKey(), CollectionOrdering.Matching);

        // FIPS 203 section 7.2 modulus check: the first 12-bit coefficient becomes 0xFFF >= q = 3329.
        byte[] unreduced = key.ExportEncapsulationKey();
        unreduced[0] = 0xFF;
        unreduced[1] |= 0x0F;
        Assert.ThrowsExactly<CryptographicException>(() => PqcMLKem.ImportEncapsulationKey(algorithm, unreduced));
        Assert.ThrowsExactly<CryptographicException>(() => PqcMLKem.ImportEncapsulationKey(algorithm, unreduced.AsSpan(1)));
        Assert.ThrowsExactly<CryptographicException>(() => PqcPublicKey.ImportSubjectPublicKeyInfo(Spki(algorithm, unreduced)));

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

        Assert.ThrowsExactly<CryptographicException>(() => PqcMLKem.ImportSubjectPublicKeyInfo(withParameters.Encode()));
    }

    [Test]
    [MethodDataSource(nameof(Algorithms))]
    public async Task Tampered_Ciphertext_Gives_An_Unrelated_Secret(string name)
    {
        using var key = PqcMLKem.GenerateKey(Kem(name));
        key.Encapsulate(out byte[] ciphertext, out byte[] secret);
        ciphertext[^1] ^= 0x80;
        byte[] rejected = key.Decapsulate(ciphertext);
        await Assert.That(rejected).IsNotEquivalentTo(secret, CollectionOrdering.Matching);
        await Assert.That(key.Decapsulate(ciphertext)).IsEquivalentTo(rejected, CollectionOrdering.Matching);
    }

    [Test]
    public void Disposed_Key_Cannot_Be_Used()
    {
        var key = PqcMLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        key.Encapsulate(out byte[] ciphertext, out _);
        key.Dispose();
        Assert.ThrowsExactly<ObjectDisposedException>(() => key.Decapsulate(ciphertext));
        Assert.ThrowsExactly<ObjectDisposedException>(() => key.ExportPrivateSeed());
    }

    /// <summary>Interoperates with the platform's ML-KEM where it exists (Windows, Linux with OpenSSL 3.5+; never Apple).</summary>
    [Test]
    [MethodDataSource(nameof(Algorithms))]
    public async Task Interoperates_With_The_Platform_MLKem(string name)
    {
        Skip.Unless(MLKem.IsSupported, "The platform has no ML-KEM to compare with.");
        var algorithm = Kem(name);

        using var ours = PqcMLKem.GenerateKey(algorithm);
        using var platform = MLKem.ImportPkcs8PrivateKey(ours.ExportPkcs8PrivateKey());
        await Assert.That(platform.ExportDecapsulationKey()).IsEquivalentTo(ours.ExportDecapsulationKey(), CollectionOrdering.Matching);
        ours.Encapsulate(out byte[] c1, out byte[] s1);
        await Assert.That(platform.Decapsulate(c1)).IsEquivalentTo(s1, CollectionOrdering.Matching);
        platform.Encapsulate(out byte[] c2, out byte[] s2);
        await Assert.That(ours.Decapsulate(c2)).IsEquivalentTo(s2, CollectionOrdering.Matching);

        using var platformKey = MLKem.GenerateKey(algorithm);
        using var imported = PqcMLKem.ImportPkcs8PrivateKey(platformKey.ExportPkcs8PrivateKey());
        await Assert.That(imported.ExportEncapsulationKey()).IsEquivalentTo(platformKey.ExportEncapsulationKey(), CollectionOrdering.Matching);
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
