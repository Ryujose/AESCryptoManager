using System.Diagnostics;
using System.Reflection;

namespace AESCryptoManager.Tests;

/// <summary>
/// Runs tools/UnitySmoke (the netstandard2.1 build of the library) on Unity's own Mono runtime,
/// which differs from .NET 11 (for example, AesGcm throws PlatformNotSupportedException there).
/// Set UNITY_MONO_PATH to point at a specific mono.exe; otherwise the newest Unity 6 editor
/// installed through Unity Hub is used. Inconclusive when no Unity Mono is found.
/// </summary>
[TestClass]
public sealed class UnityMonoSmokeTests
{
    [TestMethod]
    public async Task SmokeRunner_PassesOnUnityMono()
    {
        string? mono = FindUnityMono();
        if (mono is null)
        {
            Assert.Inconclusive("Unity 6 Mono not found. Install Unity 6 through Unity Hub or set UNITY_MONO_PATH.");
        }

        string artifacts = GetBuildMetadata("ArtifactsPath");
        string pivot = GetBuildMetadata("Configuration").ToLowerInvariant();
        string host = Path.Combine(artifacts, "bin", "UnitySmoke.Host", pivot, "UnitySmoke.Host.exe");
        string smokeDirectory = Path.Combine(artifacts, "bin", "UnitySmoke", pivot);

        var startInfo = new ProcessStartInfo(mono)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        startInfo.ArgumentList.Add(host);
        startInfo.ArgumentList.Add(smokeDirectory);

        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(1));
        using Process process = Process.Start(startInfo)
            ?? throw new InvalidOperationException($"Could not start {mono}.");
        Task<string> stdout = process.StandardOutput.ReadToEndAsync(timeout.Token);
        Task<string> stderr = process.StandardError.ReadToEndAsync(timeout.Token);
        await process.WaitForExitAsync(timeout.Token);
        string output = await stdout + await stderr;

        Assert.AreEqual(0, process.ExitCode, output);
        Assert.Contains("PASS loaded build is netstandard2.1", output);
    }

    private static string GetBuildMetadata(string key) =>
        typeof(UnityMonoSmokeTests).Assembly
            .GetCustomAttributes<AssemblyMetadataAttribute>()
            .Single(attribute => attribute.Key == key)
            .Value ?? throw new InvalidOperationException($"Build metadata '{key}' is empty.");

    private static string? FindUnityMono()
    {
        string? fromEnvironment = Environment.GetEnvironmentVariable("UNITY_MONO_PATH");
        if (!string.IsNullOrEmpty(fromEnvironment))
        {
            return File.Exists(fromEnvironment) ? fromEnvironment : null;
        }

        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        string editors = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Unity", "Hub", "Editor");
        if (!Directory.Exists(editors))
        {
            return null;
        }

        return Directory.GetDirectories(editors, "6000.*")
            .Select(directory => (Directory: directory, Version: ParseEditorVersion(Path.GetFileName(directory))))
            .OrderByDescending(editor => editor.Version)
            .Select(editor => Path.Combine(editor.Directory, "Editor", "Data", "MonoBleedingEdge", "bin", "mono.exe"))
            .FirstOrDefault(File.Exists);
    }

    // "6000.5.8f1" -> 6000.5.8
    private static Version ParseEditorVersion(string name) =>
        Version.TryParse(new string([.. name.TakeWhile(c => char.IsDigit(c) || c == '.')]), out Version? version)
            ? version
            : new Version(0, 0);
}
