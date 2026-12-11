namespace PqcCrypto.Cli;

public class CtrlCCancellationTokenSource : CancellationTokenSource
{
    public CtrlCCancellationTokenSource()
    {
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            this.Cancel();
        };
    }
}