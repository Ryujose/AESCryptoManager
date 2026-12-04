using System.Security.Cryptography;
using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AESCryptoManager.App.ViewModels;

/// <summary>A problem with what the user entered; its message is shown as is.</summary>
public sealed class InputException(string message) : Exception(message);

/// <summary>
/// Base for every page: a status line, a busy flag, cancellation, and one place that turns expected
/// failures into messages. Decryption failures show the library's single generic message; nothing
/// is ever logged.
/// </summary>
public abstract partial class PageViewModel : ObservableObject
{
    private CancellationTokenSource? _cancellation;

    protected PageViewModel() => Status = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasStatus))]
    public partial string Status { get; set; }

    [ObservableProperty]
    public partial bool IsError { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsIdle))]
    public partial bool IsBusy { get; set; }

    public bool HasStatus => Status.Length > 0;

    public bool IsIdle => !IsBusy;

    /// <summary>Runs an operation that returns its success message.</summary>
    protected Task RunAsync(Func<Task<string>> operation) => RunAsync(_ => operation());

    /// <summary>Runs an operation that <see cref="CancelCommand"/> can cancel.</summary>
    protected async Task RunAsync(Func<CancellationToken, Task<string>> operation)
    {
        using var cancellation = new CancellationTokenSource();
        _cancellation = cancellation;
        IsBusy = true;
        Status = string.Empty;
        try
        {
            ShowResult(await operation(cancellation.Token), isError: false);
        }
        catch (OperationCanceledException)
        {
            ShowResult("Cancelled.", isError: true);
        }
        catch (InputException exception)
        {
            ShowResult(exception.Message, isError: true);
        }
        catch (CryptographicException exception)
        {
            ShowResult(exception.Message, isError: true);
        }
        catch (ArgumentException exception)
        {
            ShowResult(exception.Message, isError: true);
        }
        catch (IOException exception)
        {
            ShowResult($"File error: {exception.Message}", isError: true);
        }
        catch (UnauthorizedAccessException exception)
        {
            ShowResult($"Access denied: {exception.Message}", isError: true);
        }
        catch (OutOfMemoryException)
        {
            // A buffer bigger than the memory Windows can give: the failed allocation is safe to recover from, and
            // the library has already removed any partial output.
            ShowResult("There isn't enough memory for this. Choose a smaller memory buffer and try again.", isError: true);
        }
        finally
        {
            _cancellation = null;
            IsBusy = false;
        }
    }

    protected void ShowResult(string message, bool isError)
    {
        IsError = isError;
        Status = message;
    }

    protected static byte[] DecodeBase64(string text)
    {
        try
        {
            return Convert.FromBase64String(text.Trim());
        }
        catch (FormatException)
        {
            throw new InputException("That isn't valid Base64.");
        }
    }

    protected static byte[] Utf8(string text) => Encoding.UTF8.GetBytes(text);

    protected static string RequirePath(string path, string whatToChoose) =>
        string.IsNullOrWhiteSpace(path) ? throw new InputException($"Choose {whatToChoose} first.") : path.Trim();

    [RelayCommand]
    private void Cancel() => _cancellation?.Cancel();
}
