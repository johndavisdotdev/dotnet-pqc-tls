namespace PqcHttpClient;

public interface IPqcHttpClient
{
    Task<PqcHttpResponse> SendAsync(PqcHttpRequest request, CancellationToken token = default);
}