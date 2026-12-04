using System.Reflection;

namespace UnitySmoke.Host;

internal static class Program
{
    private static int Main(string[] args)
    {
        if (args.Length != 1)
        {
            Console.Error.WriteLine("Usage: mono UnitySmoke.Host.exe <folder containing UnitySmoke.dll>");
            return 2;
        }

        string smokeDirectory = Path.GetFullPath(args[0]);

        // Resolve UnitySmoke's dependencies (AESCryptoManager.dll, ...) from its own folder.
        AppDomain.CurrentDomain.AssemblyResolve += (_, eventArgs) =>
        {
            string candidate = Path.Combine(smokeDirectory, new AssemblyName(eventArgs.Name).Name + ".dll");
            return File.Exists(candidate) ? Assembly.LoadFrom(candidate) : null;
        };

        Assembly smoke = Assembly.LoadFrom(Path.Combine(smokeDirectory, "UnitySmoke.dll"));
        MethodInfo run = smoke.GetType("UnitySmoke.Smoke", throwOnError: true)!.GetMethod("Run")!;
        var failures = (int)run.Invoke(null, [Console.Out])!;
        return failures == 0 ? 0 : 1;
    }
}
