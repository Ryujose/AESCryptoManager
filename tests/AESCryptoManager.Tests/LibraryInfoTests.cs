using System.Diagnostics;

namespace AESCryptoManager.Tests;

[TestClass]
public sealed class LibraryInfoTests
{
    // SignPath Foundation only signs files whose metadata names the project, with the release's version.
    [TestMethod]
    public void FileMetadata_NamesTheProduct()
    {
        FileVersionInfo info = FileVersionInfo.GetVersionInfo(typeof(LibraryInfo).Assembly.Location);

        Assert.AreEqual("AESCryptoManager", info.ProductName);
        Assert.AreEqual("Jose Luis Guerra Infante", info.CompanyName);
        Assert.IsFalse(info.ProductVersion!.Contains('+', StringComparison.Ordinal), $"No commit hash in the product version: {info.ProductVersion}");
    }

    [TestMethod]
    public void TargetFramework_MatchesTheBuildUnderTest()
    {
#if TESTING_NETSTANDARD
        const string expected = "netstandard2.1";
#elif WINDOWS
        const string expected = "net11.0-windows";
#else
        const string expected = "net11.0";
#endif
        Assert.AreEqual(expected, LibraryInfo.TargetFramework);
    }
}
