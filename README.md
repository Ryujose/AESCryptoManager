# AESCryptoManager

AES-256-GCM encryption for bytes, text, typed values, streams and files, for modern .NET (11) and Unity 6.
Every result is authenticated, so any change to encrypted data is detected, and the same encrypted bytes
work on both platforms.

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
| | `Encrypt` / `Decrypt` (streams), `EncryptFile` / `DecryptFile`, `AppendLines`, `ReadAllLines`, plus `Async` versions |
| `WindowsKeyStore` | `GetOrCreate`, `TryGet`, `Save`, `Delete` (Windows build only) |
| `LibraryInfo` | `TargetFramework`: which build is loaded |

Every byte, text and value method takes optional `associatedData`. It binds the result to a context, such as a
save-slot id, without storing it; decryption succeeds only with the same bytes. Every decryption failure
throws `CryptographicException("The data could not be decrypted.")`. Each typed value encrypts to 35 bytes
plus its size (an `int` becomes 39 bytes), so serialize many values together (for example as JSON) and
encrypt them once.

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
- manage named keys, stored with DPAPI under `HKCU\Software\AESCryptoManager\App`. Keys can be exported and imported as Base64, so the game and the app can share a key.

```
dotnet run --project src/AESCryptoManager.App
```

To get a folder that runs on any Windows 10 1809+ PC without installing anything (about 175 MB):

```
dotnet publish src/AESCryptoManager.App -c Release -r win-x64 --self-contained   # or win-arm64
```

The output goes to `artifacts/publish/AESCryptoManager.App/release_win-x64/`. Start `AESCryptoManager.App.exe`.
Encrypted files get the extension `.aesc`. The app needs the `net11.0-windows` library build, so don't set
`EnableWindowsKeyStore=false` when building it.

## Releases

Pushing a version tag builds, tests and publishes a GitHub Release (`.github/workflows/release.yml`):

```
git tag v2.0.0          # or v2.0.0-beta.1, which is published as a pre-release
git push origin v2.0.0
```

Each release attaches:
- the desktop app for x64 and ARM64 (unzip and run);
- a Unity zip with the DLLs for `Assets/Plugins`;
- the NuGet package with its symbols;
- `SHA256SUMS.txt`.

Before packaging, the published app is launched once to make sure it starts. The same steps run locally with
`./eng/Build-Release.ps1 -Version 2.0.0`, which writes everything to `artifacts/release/`.

Every push to `main` and every pull request also runs `.github/workflows/ci.yml`. It builds and tests
everything, publishes the app, and launches the published app.

## License

MIT; see [LICENSE](LICENSE). The release downloads also bundle third-party components (BouncyCastle in the
Unity zip; the .NET and Windows App SDK runtimes in the app). Their licenses are listed in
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
one test starts the real app, so its window opens for a moment. The format is specified in
[docs/format-v1.md](docs/format-v1.md).
