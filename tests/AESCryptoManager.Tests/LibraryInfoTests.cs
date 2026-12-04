namespace AESCryptoManager.Tests;

[TestClass]
public sealed class LibraryInfoTests
{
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
