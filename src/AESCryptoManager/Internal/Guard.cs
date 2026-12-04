namespace AESCryptoManager.Internal;

internal static class Guard
{
    internal static T NotNull<T>(T? value, string parameterName)
        where T : class
        => value ?? throw new ArgumentNullException(parameterName);

    internal static string NotNullOrEmpty(string? value, string parameterName)
    {
        if (value is null)
        {
            throw new ArgumentNullException(parameterName);
        }

        if (value.Length == 0)
        {
            throw new ArgumentException("The value cannot be empty.", parameterName);
        }

        return value;
    }
}
