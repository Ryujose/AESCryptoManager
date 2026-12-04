namespace AESCryptoManager;

/// <summary>
/// Describes the build of AESCryptoManager that is loaded at run time.
/// </summary>
public static class LibraryInfo
{
    /// <summary>
    /// Gets the target framework this build of the library was compiled for: <c>net11.0</c> for modern
    /// .NET, <c>net11.0-windows</c> for modern .NET with <c>WindowsKeyStore</c>, or <c>netstandard2.1</c>
    /// for Unity.
    /// </summary>
    public static string TargetFramework =>
#if NET11_0_OR_GREATER && WINDOWS
        "net11.0-windows";
#elif NET11_0_OR_GREATER
        "net11.0";
#elif NETSTANDARD2_1
        "netstandard2.1";
#else
#error Unsupported target framework.
#endif
}
