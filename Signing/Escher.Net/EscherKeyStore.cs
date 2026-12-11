using System.Collections.Concurrent;

namespace Escher.Net;

/// <summary>Looks up the shared secret of an Escher client key ("key DB" in the reference implementations).</summary>
public interface IEscherKeyStore
{
    /// <summary>Returns the secret for <paramref name="accessKeyId"/>, or <see langword="null"/> if the key is unknown.</summary>
    ValueTask<string?> GetSecretAsync(string accessKeyId, CancellationToken cancellationToken = default);
}

/// <summary>A thread-safe in-memory key store, suitable for configuration-provided keys and tests.</summary>
public sealed class InMemoryEscherKeyStore : IEscherKeyStore
{
    private readonly ConcurrentDictionary<string, string> _keys = new(StringComparer.Ordinal);

    public InMemoryEscherKeyStore()
    {
    }

    public InMemoryEscherKeyStore(IEnumerable<KeyValuePair<string, string>> keys)
    {
        foreach (var (id, secret) in keys)
            Add(id, secret);
    }

    public InMemoryEscherKeyStore(params EscherCredentials[] credentials)
    {
        foreach (var c in credentials)
            Add(c.AccessKeyId, c.Secret);
    }

    public InMemoryEscherKeyStore Add(string accessKeyId, string secret)
    {
        ArgumentException.ThrowIfNullOrEmpty(accessKeyId);
        ArgumentException.ThrowIfNullOrEmpty(secret);
        _keys[accessKeyId] = secret;
        return this;
    }

    public bool Remove(string accessKeyId) => _keys.TryRemove(accessKeyId, out _);

    public ValueTask<string?> GetSecretAsync(string accessKeyId, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(_keys.TryGetValue(accessKeyId, out var secret) ? secret : null);
}
