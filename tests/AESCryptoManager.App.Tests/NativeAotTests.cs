using System.Collections;
using System.Reflection;
using AESCryptoManager.App.ViewModels;

namespace AESCryptoManager.App.Tests;

[TestClass]
public sealed class NativeAotTests
{
    // The published app is Native AOT. C#/WinRT can only hand XAML a list whose type it sees at build time;
    // a list behind an interface (such as IReadOnlyList<string> filled by a collection expression) builds without a
    // warning and then crashes the published app when its page opens (it did with the Values page and the
    // Memory buffer units). eng/Test-PublishedApp.ps1 catches that in the published app; this catches the cause
    // in every test run.
    [TestMethod]
    public void ViewModels_NeverExposeAListAsAnInterface()
    {
        Type[] viewModels = typeof(PageViewModel).Assembly.GetExportedTypes()
            .Where(type => type.Namespace == typeof(PageViewModel).Namespace)
            .ToArray();
        Assert.IsTrue(viewModels.Length >= 8, "Found the view models.");

        string[] offenders = viewModels
            .SelectMany(type => type.GetProperties(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly))
            .Where(property => property.PropertyType.IsInterface && typeof(IEnumerable).IsAssignableFrom(property.PropertyType))
            .Select(property => $"{property.DeclaringType!.Name}.{property.Name} ({property.PropertyType.Name})")
            .ToArray();

        Assert.AreEqual(0, offenders.Length, "Give these a concrete type, such as ReadOnlyCollection<T>: " + string.Join(", ", offenders));
    }
}
