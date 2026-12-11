using Escher.Net;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;

namespace Escher.Net.Server;

/// <summary>Hooks into Escher authentication, in the style of the JwtBearer events.</summary>
public class EscherAuthenticationEvents
{
    /// <summary>The signature was valid. Add claims to <c>context.Principal</c>, or call <c>context.Fail(...)</c> to reject.</summary>
    public Func<EscherValidatedContext, Task> OnValidated { get; set; } = _ => Task.CompletedTask;

    /// <summary>The signature was rejected. Call <c>context.NoResult()</c> or <c>context.Success()</c> to override.</summary>
    public Func<EscherAuthenticationFailedContext, Task> OnAuthenticationFailed { get; set; } = _ => Task.CompletedTask;

    /// <summary>A 401 challenge is about to be sent. Set <c>context.Handled</c> to write your own response.</summary>
    public Func<EscherChallengeContext, Task> OnChallenge { get; set; } = _ => Task.CompletedTask;

    public virtual Task Validated(EscherValidatedContext context) => OnValidated(context);

    public virtual Task AuthenticationFailed(EscherAuthenticationFailedContext context) => OnAuthenticationFailed(context);

    public virtual Task Challenge(EscherChallengeContext context) => OnChallenge(context);
}

public sealed class EscherValidatedContext(HttpContext context, AuthenticationScheme scheme, EscherAuthenticationOptions options,
    EscherAuthenticationResult escherResult)
    : ResultContext<EscherAuthenticationOptions>(context, scheme, options)
{
    public EscherAuthenticationResult EscherResult { get; } = escherResult;
}

public sealed class EscherAuthenticationFailedContext(HttpContext context, AuthenticationScheme scheme, EscherAuthenticationOptions options,
    Exception exception)
    : ResultContext<EscherAuthenticationOptions>(context, scheme, options)
{
    public Exception Exception { get; } = exception;
}

public sealed class EscherChallengeContext(HttpContext context, AuthenticationScheme scheme, EscherAuthenticationOptions options,
    AuthenticationProperties properties, Exception? authenticateFailure)
    : PropertiesContext<EscherAuthenticationOptions>(context, scheme, options, properties)
{
    /// <summary>Why authentication failed, if it did.</summary>
    public Exception? AuthenticateFailure { get; } = authenticateFailure;

    /// <summary>Set to true when the event wrote the response itself.</summary>
    public bool Handled { get; private set; }

    public void HandleResponse() => Handled = true;
}
