using Escher.Net;
using Escher.Net.Server;
using Microsoft.AspNetCore.Authentication;

namespace Microsoft.Extensions.DependencyInjection;

public static class EscherAuthenticationExtensions
{
    /// <summary>Adds Escher authentication under the default "Escher" scheme.</summary>
    public static AuthenticationBuilder AddEscher(this AuthenticationBuilder builder, Action<EscherAuthenticationOptions> configureOptions) =>
        builder.AddEscher(EscherAuthenticationDefaults.AuthenticationScheme, configureOptions);

    public static AuthenticationBuilder AddEscher(this AuthenticationBuilder builder, string authenticationScheme,
        Action<EscherAuthenticationOptions> configureOptions) =>
        builder.AddEscher(authenticationScheme, displayName: null, configureOptions);

    public static AuthenticationBuilder AddEscher(this AuthenticationBuilder builder, string authenticationScheme, string? displayName,
        Action<EscherAuthenticationOptions> configureOptions)
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder.AddScheme<EscherAuthenticationOptions, EscherAuthenticationHandler>(authenticationScheme, displayName, configureOptions);
    }

    /// <summary>Registers an in-memory <see cref="IEscherKeyStore"/> holding <paramref name="credentials"/>.</summary>
    public static IServiceCollection AddEscherKeyStore(this IServiceCollection services, params EscherCredentials[] credentials)
    {
        ArgumentNullException.ThrowIfNull(services);
        return services.AddSingleton<IEscherKeyStore>(new InMemoryEscherKeyStore(credentials));
    }

    /// <summary>Registers a custom <see cref="IEscherKeyStore"/> implementation, e.g. one backed by a database or vault.</summary>
    public static IServiceCollection AddEscherKeyStore<TKeyStore>(this IServiceCollection services)
        where TKeyStore : class, IEscherKeyStore
    {
        ArgumentNullException.ThrowIfNull(services);
        return services.AddSingleton<IEscherKeyStore, TKeyStore>();
    }
}
