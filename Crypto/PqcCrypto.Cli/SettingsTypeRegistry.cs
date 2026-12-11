using Spectre.Console.Cli;

namespace PqcCrypto.Cli;

public static class SettingsTypeRegistry
{
    private static readonly Dictionary<Type, Type> cmdSettingsMap = new Dictionary<Type, Type>();
    
    public static void Register<TCommand, TSettings>()
        where TCommand : Command<TSettings>
        where TSettings : CommandSettings
    {
        cmdSettingsMap.Add(typeof(TCommand), typeof(TSettings));
    }
}