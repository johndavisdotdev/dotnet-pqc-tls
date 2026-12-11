using ConsoleAppFramework;

using PqcCurl;

// curl accepts bundled short flags ("-sSL", "-XPOST", "-HAccept:x"); ConsoleAppFramework wants one token per option.
args = CurlArguments.Expand(args);

// curl's -V prints the version and exits, whatever else is on the line (and needs no URL).
if (CurlArguments.WantsVersion(args))
{
    Console.Out.Write(Curl.VersionText());
    return 0;
}

await ConsoleApp.RunAsync(args, Curl.RunAsync);
return Environment.ExitCode;
