# AESCryptoManager

AES-256-GCM encryption for bytes, text, typed values, streams and files, for modern .NET (11) and Unity 6.
Every result is authenticated, so any change to encrypted data is detected, and the same encrypted bytes
work on both platforms.

## Download

The library is on [nuget.org](https://www.nuget.org/packages/AESCryptoManager/):

```
dotnet add package AESCryptoManager
```

To get a pre-release (every version before 1.0.0 is one), add `--prerelease`. The package picks the right
[build](https://github.com/Ryujose/AESCryptoManager#builds) for your project. Unity doesn't use NuGet packages:
take the Unity zip below instead.

Every version is also on the [Releases page](https://github.com/Ryujose/AESCryptoManager/releases):

- the Windows desktop app, `AESCryptoManager.App-<version>-win-x64.zip` or `-win-arm64.zip`, for Windows 10 1809
  or later. Unzip it and run `AESCryptoManager.App.exe`; nothing gets installed. See
  [what it does](https://github.com/Ryujose/AESCryptoManager#desktop-app-windows) and
  [how to remove it](https://github.com/Ryujose/AESCryptoManager#uninstalling-the-app);
- the DLLs for Unity 6, `AESCryptoManager-<version>-unity.zip`; see
  [Using it in Unity 6](https://github.com/Ryujose/AESCryptoManager#using-it-in-unity-6);
- the NuGet package and its symbols, `AESCryptoManager.<version>.nupkg` and `.snupkg`, the same package that is
  published to nuget.org;
- `SHA256SUMS.txt`, the SHA-256 checksums of the files above.

Each release's notes say whether it is code-signed; see the
[code signing policy](https://github.com/Ryujose/AESCryptoManager#code-signing-policy).

## Quick start

```csharp
using AESCryptoManager;

using EncryptionKey key = EncryptionKey.Generate();   // 32 random bytes; Dispose() wipes them
var crypto = new CryptoManager(key);                  // thread-safe; doesn't own the key

byte[] sealedText = crypto.EncryptString("player data");
string text = crypto.DecryptString(sealedText);

byte[] sealedGold = crypto.EncryptValue(250L);
long gold = crypto.DecryptInt64(sealedGold);

await crypto.EncryptFileAsync("save.json", "save.dat");
await crypto.DecryptFileAsync("save.dat", "save.json");

crypto.AppendLines("log.dat", ["level 3 cleared"]);   // plaintext never touches the disk
string[] lines = crypto.ReadAllLines("log.dat");
```

To keep a key, copy it out with `key.CopyTo(buffer)` and load it again with `EncryptionKey.FromBytes(buffer)`.
Protect the stored bytes yourself, or on Windows use `WindowsKeyStore`:

```csharp
var store = new WindowsKeyStore(@"Software\MyGame\Keys");   // HKEY_CURRENT_USER, encrypted with DPAPI
using EncryptionKey saveKey = store.GetOrCreate("save-key");
```

## API

| Type | Members |
|---|---|
| `EncryptionKey` | `Generate`, `FromBytes`, `CopyTo`, `Dispose` |
| `CryptoManager` | `Encrypt` / `Decrypt` (bytes), `EncryptString` / `DecryptString` |
| | `EncryptValue` / `DecryptInt32`, `DecryptInt64`, `DecryptDouble`, `DecryptDecimal`, `DecryptBoolean`, `DecryptChar`, `DecryptByte`, `DecryptDateTime`, `DecryptByteArray` |
| | `Encrypt` / `Decrypt` (streams), `EncryptFile` / `DecryptFile`, `AppendLines`, `ReadAllLines`, plus `Async` versions that can report progress (`IProgress<long>`) |
| `StreamingOptions` | `BufferSize`, `MaxDegreeOfParallelism`, `Default`: how streams and files are processed (`new CryptoManager(key, options)`) |
| `WindowsKeyStore` | `GetOrCreate`, `TryGet`, `Save`, `Delete` (Windows build only) |
| `LibraryInfo` | `TargetFramework`: which build is loaded |

Every byte, text and value method takes optional `associatedData`. It binds the result to a context, such as a
save-slot id, without storing it; decryption succeeds only with the same bytes. Every decryption failure
throws `CryptographicException("The data could not be decrypted.")`. Each typed value encrypts to 35 bytes
plus its size (an `int` becomes 39 bytes), so serialize many values together (for example as JSON) and
encrypt them once.

Streams and files go through memory in 64 KiB chunks, so a file far bigger than the machine's memory is fine.
By default the library works on one chunk at a time on the calling thread, which suits Unity (including
WebGL, which has no threads) and phones. On a PC, `StreamingOptions` holds more of the file in memory at once
and encrypts its chunks on several cores:

```csharp
var crypto = new CryptoManager(key, new StreamingOptions(16 * 1024 * 1024, Environment.ProcessorCount));
await crypto.EncryptFileAsync("video.mp4", "video.mp4.aesc");
```

The buffer can be any size, rounded up to whole 64 KiB chunks (one chunk is the minimum: each chunk must be whole
in memory so it can be verified before any of it is released); `StreamingOptions.MaximumBufferSize` (256 TiB, the
most one stream can hold) means the whole stream at once. Memory is taken only as data arrives, in 4 MiB
segments: never more than about twice the buffer, or twice the data if that is smaller. On a 24-core PC a 16 MiB
buffer was about 2.5 times faster than the default in memory (about 8 GB/s instead of 3 GB/s); bigger buffers
weren't faster, and with real files the disk is usually the limit. The encrypted bytes are identical with any
options, so data written with one setting reads back with any other, Unity included.

The async stream and file methods can report progress: the bytes of the source processed so far, about once per
MiB and once at the end (then the source's size), from whichever thread is doing the work:

```csharp
long total = new FileInfo("save.dat").Length;
var progress = new Progress<long>(bytes => loadingBar.value = (float)bytes / total); // e.g. a Unity Slider
await crypto.DecryptFileAsync("save.dat", "save.json", progress);
```

## Builds

| Target | For | Crypto backend | Dependencies |
|---|---|---|---|
| `net11.0` | modern .NET apps | System.Security.Cryptography | none |
| `net11.0-windows` | the same, plus `WindowsKeyStore` | System.Security.Cryptography | System.Security.Cryptography.ProtectedData |
| `netstandard2.1` | Unity 6 | BouncyCastle (`AesGcm` throws on Unity's Mono) | BouncyCastle.Cryptography |

Build without the Windows flavor with `-p:EnableWindowsKeyStore=false`.

### Using it in Unity 6

```
dotnet publish src/AESCryptoManager -f netstandard2.1 -c Release
```

Copy `AESCryptoManager.dll` and `BouncyCastle.Cryptography.dll` (and optionally `AESCryptoManager.xml`, for
code-editor docs) from `artifacts/publish/AESCryptoManager/release_netstandard2.1/` into your project's
`Assets/Plugins`. The test suite runs this build on Unity 6's own Mono runtime. IL2CPP builds aren't covered by
automated tests yet.

## Desktop app (Windows)

`src/AESCryptoManager.App` is a WinUI 3 tool built on the library. It can:

- encrypt text, typed values, single files or whole folders;
- keep an encrypted notes log;
- inspect encrypted data without the key;
- choose how much memory Files, Batch and Log use at once ("Memory buffer", from 64 KB, one encrypted chunk, up to
  256 TB, a whole file; 16 MB by default). Pick a preset, or type a size in Bytes, KB, MB, GB or TB and add it to
  the presets; a size that isn't whole chunks is shown rounded, with a note saying why. The app uses every core,
  warns when a size could need more than the PC's memory, and remembers your choice;
- follow long operations on Files, Batch and Log: percent, bytes done, speed, the buffer and threads in use, and
  time left (and, in a batch, which file is being processed);
- manage named keys, stored with DPAPI under `HKCU\Software\AESCryptoManager\App`. Keys can be exported and imported as Base64, so the game and the app can share a key.

```
dotnet run --project src/AESCryptoManager.App
```

To get a folder that runs on any Windows 10 1809+ PC without installing anything (about 65 MB):

```
dotnet publish src/AESCryptoManager.App -c Release -r win-x64 --self-contained   # or win-arm64
```

The output goes to `artifacts/publish/AESCryptoManager.App/release_win-x64/`. Start `AESCryptoManager.App.exe`.
The app is published with Native AOT: the app, its view models, the library and the .NET runtime become one
native `AESCryptoManager.App.exe`, next to the Windows App SDK runtime it needs. That makes the folder less than
half the size and the window open about a third sooner than a regular .NET app; encryption runs at the same speed,
since Windows' AES-GCM does the work either way. Publishing needs Visual Studio's C++ build tools ("Desktop
development with C++"; for `win-arm64`, also "MSVC ARM64 build tools"). `dotnet run` and debug builds don't.
Encrypted files get the extension `.aesc`. The app never suggests overwriting an existing file: decrypting
`photo.jpeg.aesc` next to the original `photo.jpeg` suggests `photo (decrypted).jpeg`. The app needs the `net11.0-windows` library build, so don't set
`EnableWindowsKeyStore=false` when building it.

### Uninstalling the app

The app installs nothing: to remove it, delete its folder. It keeps data in two places, which you can delete too:

- its keys, in the registry under `HKEY_CURRENT_USER\Software\AESCryptoManager\App`, and its settings, in the
  `Settings` subkey of that key. Anything encrypted with a deleted key can never be decrypted again, unless
  you exported the key;
- the Log page's default file, `%LOCALAPPDATA%\AESCryptoManager\notes.aesc`.

## Releases

Releases are made by GitHub Actions (`.github/workflows/release.yml`), which is also the only place a version comes from.
Every other build is `0.0.0-dev`. To release:

- on GitHub: **Actions → Release → Run workflow** on `main`, and enter the version, for example `1.0.0`. The
  workflow creates the tag `v1.0.0`. A version like `1.1.0-beta.1` is published as a pre-release;
- or push a tag yourself: `git tag v1.0.0` then `git push origin v1.0.0`.

Each release attaches:
- the desktop app for x64 and ARM64 (unzip and run);
- a Unity zip with the DLLs for `Assets/Plugins`;
- the NuGet package with its symbols;
- `SHA256SUMS.txt`.

Before packaging, the published app is started and every page opened once, to make sure none crashes. The same
steps run locally with `./eng/Build-Release.ps1 -Version 1.0.0`, which writes everything to `artifacts/release/`
(add `-Runtimes win-x64` without the ARM64 C++ build tools).

Every push to `main` and every pull request also runs `.github/workflows/ci.yml`. It builds and tests
everything, publishes the app and opens every page of the published app, and compiles the ARM64 app.

## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org).

**Status:** the application to SignPath Foundation is pending. Until it is approved, releases are unsigned;
each release's notes say whether it is signed.

What gets signed: only files built from this repository by the release workflow on GitHub Actions. That means
`AESCryptoManager.App.exe` in the app zips (Native AOT compiles the app and the library into it) and
`AESCryptoManager.dll` in the Unity zip. Third-party files keep their own publishers' signatures. Every signing
request is approved by hand.

Team roles:

- Committers and reviewers: [Ryujose](https://github.com/Ryujose)
- Approvers: [Ryujose](https://github.com/Ryujose)

Privacy policy: This program will not transfer any information to other networked systems unless specifically
requested by the user or the person installing or operating it.

## License

MIT; see [LICENSE](LICENSE). The release downloads also bundle third-party components (BouncyCastle in the
Unity zip; the .NET and Windows App SDK runtimes and CommunityToolkit.Mvvm in the app). Their licenses are listed in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md), which ships inside every zip.

## Building and testing

Requires the .NET SDK 11.0.100 (pinned in `global.json`).

```
dotnet build
dotnet test --solution AESCryptoManager.slnx
```

The tests cover all three builds: official NIST AES-GCM and RFC 5869 HKDF vectors on both crypto
backends, byte-exact format vectors, and tampering and truncation cases. If Unity 6 is installed, they also
run the Unity build on Unity's Mono runtime. The app's view models are tested through in-memory fakes, and
one test starts the real app, so its window opens for a moment. To check a published app (Native AOT can fail
where a debug build works), run `./eng/Test-PublishedApp.ps1 -AppPath <folder>/AESCryptoManager.App.exe`: it
opens every page. The format is specified in
[docs/format-v1.md](docs/format-v1.md).
