# AESCryptoManager: rules for Claude

AES-256-GCM encryption library (originally 2016-2018), rebuilt in 2026 in phases (first public release: 1.0.0). Read this whole file before making any change; `README.md` describes the API and `docs/format-v1.md` the data format.

## Decisions (agreed 2026-12-03/04)

| Topic | Decision |
|---|---|
| Target frameworks | `net11.0` (SDK 11.0.100) for modern apps, using current .NET/C# features; `net11.0-windows` = net11.0 + `WindowsKeyStore`; `netstandard2.1` for the Unity 6 game. One multi-targeted library: `src/AESCryptoManager`. |
| Old data | **None exists**: nothing was ever built on the old library. Clean break: no legacy decrypt path, no Rijndael-256, no BinaryFormatter, no NrbfDecoder. |
| Public API | `EncryptionKey`, `CryptoManager` (bytes, strings, typed values, streams, files, `AppendLines`/`ReadAllLines`, sync + async), `WindowsKeyStore`, `LibraryInfo`. Approved 2026-12-04. |
| Typed values | Kept (user's choice, knowing the cost): int, long, double, decimal, bool, char, byte, DateTime, byte[]. Tag numbers are part of format v1 and never change. |
| Encrypted append | Kept as `AppendLines`: decrypt in memory, append, re-encrypt to a temp file, atomic replace; plaintext never on disk. `ReadAllLines` added as its read-back counterpart. "Delete original file" was dropped. |
| Crypto backend | `net11.0`: `System.Security.Cryptography` (`AesGcm`, `HKDF`). `netstandard2.1`: BouncyCastle 2.7.0, because `AesGcm` throws `PlatformNotSupportedException` on Unity 6 Mono (verified). Outputs are byte-identical (verified by vectors on both). |
| Windows key store | Replaces the old `RegistryManager`. MSBuild property `EnableWindowsKeyStore` (default `true`, in `Directory.Build.props`) adds the `net11.0-windows` build that contains it; `net11.0` and `netstandard2.1` never do. Keys protected with DPAPI (CurrentUser), bound to their name; never plain text. |
| Packages | Library: BouncyCastle.Cryptography 2.7.0 (netstandard2.1 only), System.Security.Cryptography.ProtectedData 11.0.0 (net11.0-windows only). App only: Microsoft.WindowsAppSDK.WinUI 2.7.0 (just the WinUI part, not the AI/ML/Search/Widgets metapackage), Microsoft.Windows.SDK.BuildTools 10.0.28000.3231, CommunityToolkit.Mvvm 8.4.2. Versions in `Directory.Packages.props`. All approved 2026-12-04. |
| Desktop app (step 4, agreed 2026-12-04) | WinUI 3 app `src/AESCryptoManager.App` replaces the deleted UWP projects. Pages: Text, Values, Files, Batch, Log, Inspect, Keys (with Base64 import/export behind a confirmation). MVVM with CommunityToolkit.Mvvm; view models in `src/AESCryptoManager.App.Core` (no UI dependency, unit-tested). Unpackaged, Windows App SDK runtime bundled (`WindowsAppSDKSelfContained`), x64 + ARM64, `net11.0-windows10.0.19041.0`, Windows 10 1809+. Keys live under `HKCU\Software\AESCryptoManager\App`. Encrypted files use the extension `.aesc`. |
| Memory buffer (2026-12-04) | Additive `StreamingOptions` (`BufferSize`: any size, rounded up to whole 64 KiB chunks, up to `MaximumBufferSize` = 256 TiB, the most one stream holds; `MaxDegreeOfParallelism`) and `new CryptoManager(key, options)`. **No other limit** (the user's choice): buffers are stored in 4 MiB segments allocated as data arrives (`ChunkSlots`), so memory never exceeds about twice the buffer or twice the data. The chunks of a buffer are sealed/opened in parallel; the encrypted bytes never depend on the options. `StreamingOptions.Default` (64 KiB, one thread, no extra threads) stays the default for Unity (WebGL has no threads). App: one "Memory buffer" control shared by Files, Batch and Log (presets 64 KB, 1 MB, 16 MB default, 64 MB, 256 MB, 1 GB, plus the user's own; units Bytes/KB/MB/GB/TB, 1 KB = 1024), all cores, a warning (not a refusal) above the PC's memory. 64 KB is the minimum (the user's choice, 2026-12-04, over a v2 format with smaller chunks: 1 KB chunks measured 4.4x slower and 1.6% bigger): a typed size that can't be used as is (below 64 KB, not whole chunks, above 256 TB) is replaced in the box by the size in use, keeping the user's unit when it is at least 1 of it, with `SizeNote` saying why. Remembered under `HKCU\Software\AESCryptoManager\App\Settings`. |
| Progress (2026-12-04) | The async stream/file methods have overloads taking `IProgress<long>`: bytes of the source processed so far, about once per MiB and once at the end. The app shows percent, bytes, speed, the buffer and threads in use ("16 MB buffer, 24 threads") and time left on Files, Batch (with the current file) and Log (`TransferProgress`), only for operations longer than a moment. Pages create the `StreamingOptions` once and pass the same object to the operation and to `TrackAsync`, so the line shows what is really used. |
| Library additions (step 4) | `EncryptedDataInfo` (+ `EncryptedDataKind`): read-only description of encrypted data without the key, for the Inspect page. `WindowsKeyStore.GetNames()`, for the Keys page. Both additive. |
| CI and releases (step 5, agreed 2026-12-04) | GitHub repo `AESCryptoManager` on the user's account, which the user creates. It starts **private** and goes public "when all is good". `ci.yml`: build + test + publish + launch the published app, on pushes to `main` and on PRs. `release.yml`: started from "Run workflow" (version input, on `main`; it creates the tag) or by a pushed `v*` tag, runs `eng/Build-Release.ps1`, which produces app zips (x64/ARM64), a Unity zip, a NuGet package + symbols and SHA256SUMS, then creates the GitHub Release; tags with `-` become pre-releases. nuget.org push: wired up, runs only once a `NUGET_API_KEY` secret exists (when public). |
| Versioning (2026-12-04) | Versions come **only** from the Release workflow: its version input or a `vX.Y.Z` tag, passed to `eng/Build-Release.ps1 -Version`. Never hard-code a release version; `Directory.Build.props` holds the placeholder `0.0.0-dev` for every other build. The first public release is **1.0.0** (the user's choice). The data format version ("v1" in `docs/format-v1.md`) is a separate number. |
| License (2026-12-04) | MIT (`LICENSE`, `PackageLicenseExpression` MIT). `THIRD-PARTY-NOTICES.md` lists every redistributed component (BouncyCastle in the Unity zip; .NET runtime, CommunityToolkit.Mvvm, Windows App SDK, Windows SDK projection and WebView2 loader in the app zips), and both files ship inside every zip. Adding or upgrading a dependency means updating that file. |
| Repository contents | Audited 2026-12-04 before the first push: no keys, certificates or tokens in any published file. The only personal data is the copyright holder, the user's full name, in `LICENSE` and the package `Copyright` and as `Authors`/`Company` (the user's choice: no company name is used anywhere, only the user's name). `.idea/` is untracked (IDE settings stay local). `CLAUDE.md` is public too, so never put secrets, personal data or anything private in it. The commit author email is visible (the user's choice). |
| Code signing (2026-12-04) | **SignPath Foundation** (free program for open source; the user is an individual in Barcelona, so Azure Artifact Signing isn't available to them). Publisher shown: "SignPath Foundation". Order: go public → publish a first unsigned release (SignPath requires the project to be "released") → user applies at signpath.org with 2FA on GitHub and SignPath → after approval the user adds secret `SIGNPATH_API_TOKEN` and repo variables `SIGNPATH_ORGANIZATION_ID`, `SIGNPATH_PROJECT_SLUG`, `SIGNPATH_POLICY_SLUG`, and pastes `.signpath/artifact-configuration.xml` into SignPath as the default artifact configuration. From then on every tagged release waits for the user's approval in SignPath. |
| Still open before going public | GitHub Pages download page (needs a public repo on a free plan). Post-quantum: AES-256 is already considered quantum-resistant; ML-KEM/ML-DSA only matter if public-key features (key exchange, signatures) get added, possibly as a second package (the user may extend the project; the repo can be renamed then). |
| Git history on GitHub | The user chose to start `main` as **one fresh commit** with only the rebuilt code: the 2018 code never appears in the public history. The full step-by-step history stays local in the `upgrade/phase-*` branches. The user keeps their current commit email. |
| Version control | Until step 5's first push: local repo, no remote; the old `main` (`538db15`, untouched 2018 code) is kept as the local branch `archive/main-2018`, and the step history lives in the local `upgrade/phase-*` branches. After it: `main` on GitHub is the trunk; new work goes through branches and PRs. |

## Phases

1. Done: rules + git baseline.
2. Done: SDK 11.0.100, `global.json`, `nuget.config`, `Directory.Build.props`, `AESCryptoManager.slnx`, library skeleton, MSTest 4.5.3, Unity Mono smoke runner.
3. Done: new API, AES-256-GCM on both backends, chunked stream/file format, typed values, encrypted append, Windows key store, docs. Old library/test projects and `AESCryptoManager.sln` deleted.
4. Done: WinUI 3 app with seven pages, App.Core view models + tests, `EncryptedDataInfo`, `WindowsKeyStore.GetNames()`. UWP projects deleted.
5. CI and releases on GitHub: `.github/workflows/ci.yml` and `release.yml`, `eng/Build-Release.ps1`, `eng/Test-PublishedApp.ps1`, NuGet package metadata. Finished by turning `main` into one fresh commit and pushing it to the user's private repo, only after the user's explicit OK.

Work one phase at a time on its own branch (`upgrade/phase-<n>-<topic>`) and stop for review at the end of each phase.

## Ask before doing

- Changing an algorithm, mode, key/nonce/tag size, chunk size, default value, type tag, or any byte of data format v1 (`docs/format-v1.md`). A real format change means a new format version, never an edit to v1.
- Adding, upgrading or removing a NuGet dependency (it must also work in Unity, see Platform rules).
- Renaming or removing public types/members (the API is published).
- Deleting projects, files or folders; installing software (SDKs, workloads, tools).
- Git: commit only when asked; push only when the user explicitly says so (nothing is pushed by default); never rewrite or force-update `main` (the one-time fresh start in step 5 was the user's explicit choice).
- Pull request titles use Conventional Commits types: `feat`, `fix`, `chore`, `docs`, `ci`, `build`, `test`, `refactor`, with an optional scope, e.g. `feat(release): ...`. Descriptions follow `.github/pull_request_template.md`: Summary, Key points, How to test.
- GitHub: never change repo visibility, secrets, settings or releases yourself. Creating releases is done only by pushing a tag, and only when asked.

## Cryptography rules (non-negotiable)

- Never implement crypto primitives by hand. Only `Internal/AesGcmBackend.cs` touches primitives: `System.Security.Cryptography` on `net11.0`, BouncyCastle on `netstandard2.1`.
- AES-256-GCM, a fresh 12-byte nonce per message from `RandomNumberGenerator`, 16-byte tag, header authenticated as associated data. Streams: per-stream key via HKDF-SHA256, nonce = prefix | chunk index | last flag (Tink design). Never reuse a nonce with the same key; the public API never accepts caller-chosen nonces. The only way to inject randomness is the internal `RandomFill` test hook.
- The format must be byte-identical across both backends. `FormatTests` (pinned vectors + layout rebuilt from the spec) and `BackendKnownAnswerTests` (NIST CAVP, RFC 5869) run on both builds; `tools/UnitySmoke` runs them on Unity's Mono.
- Wipe key material and temporary plaintext with `CryptographicOperations.ZeroMemory` over the exact byte length; use `SensitiveBuffer`, not `MemoryStream`, to collect plaintext. No P/Invoke. (BouncyCastle keeps internal key copies it can't wipe; that's documented in `AesGcmBackend`.)
- Dispose every `AesGcm`, key buffer and stream. Never share a cipher instance between threads; `CryptoManager` creates one per operation, and parallel chunk processing creates one per chunk.
- `StreamingOptions` changes how streams are processed, never their bytes: `StreamingOptionsTests` pins the format vector for every option (including small internal segment sizes that cross segment boundaries) and checks that tampering, truncation and reordering are still caught in parallel. A reader releases a buffer's plaintext only after every chunk in it has verified (`ABuffer_ReleasesNoPlaintext_UntilAllOfItVerifies`), and a huge buffer takes memory only for the data (`HugeBuffer_TakesMemoryOnlyForTheData`).
- Never put keys, nonces or plaintext in exceptions, logs, `ToString()` or test output; don't chain exceptions whose message quotes plaintext. Decryption failures throw `Errors.DecryptionFailed()` ("The data could not be decrypted.") and nothing else.
- Never weaken a check to make a test pass (swallowing tag failures, skipping authentication).
- Hard-coded keys exist only in tests (`TestVectors.TestKeyBytes()`, 0x40..0x5f), named as test vectors.

## Platform rules

- The core library is platform-neutral: no P/Invoke, no Windows registry, no Windows-only APIs. Windows-only code lives only in `src/AESCryptoManager/Windows/`, compiled only for `net11.0-windows`, marked `[SupportedOSPlatform("windows")]`.
- `netstandard2.1` serves Unity 6 (Mono and IL2CPP, every Unity platform). Shared code uses only netstandard2.1 APIs; modern-only code goes behind `#if NET`. No reflection, no reflection-based serializers (IL2CPP code stripping). Dependencies must be pure managed DLLs that can be copied into `Assets/Plugins`, because Unity does not consume NuGet.
- APIs that compile for `netstandard2.1` can still throw on Unity's Mono at runtime (`AesGcm` does). Anything the Unity build relies on gets a check in `tools/UnitySmoke/Smoke.cs`.
- On `net11.0`, prefer modern APIs (`Span<T>`, `AesGcm`, `HKDF`, pinned arrays) and current C# features, as long as shared code still compiles for `netstandard2.1`. The net11.0 builds have `IsAotCompatible` on; keep them warning-free.
- Library async code uses `ConfigureAwait(false)` (Unity has a main-thread SynchronizationContext). App view models must NOT: they update bound properties after `await` and need to stay on the UI thread.

## App rules

- View models and services go in `AESCryptoManager.App.Core`, never referencing WinUI. Windows-specific services (pickers, clipboard, dialogs) are interfaces there, implemented in `src/AESCryptoManager.App/Platform`. Pages are XAML + `x:Bind` with a code-behind that only holds the view model.
- Files, Batch and Log pass `MemoryBuffer.CreateOptions()` to every key operation (`KeySession.Use/UseAsync(..., options)`) and run file operations through their `TransferProgress` (`TrackAsync` + `Reporter`), which stores reports from any thread and refreshes the UI a few times a second on its own thread. An `OutOfMemoryException` (a buffer bigger than Windows can give) becomes a message suggesting a smaller buffer. Preferences go through `ISettingsStore` (`RegistrySettingsStore`, under `App\Settings`, never mixed with keys); tests use `InMemorySettingsStore`. Opening the app saves nothing.
- Every action goes through `PageViewModel.RunAsync`, which maps expected failures to a status message. Decryption failures show the library's generic message; nothing is logged.
- Keys never outlive an operation: `KeySession.Use/UseAsync` loads the active key, uses it and disposes it. Exporting a key needs a confirmation and goes to the clipboard as sensitive (no history, no roaming), never on screen.
- Anything destructive (replacing a file, deleting or overwriting a key, writing into a non-empty folder) asks first through `IDialogService`; tests cover both answers.
- The Files page has separate "Encrypt a file" and "Decrypt a file" sections with their own inputs; never share paths between the two operations (a shared pair made Decrypt act on the just-encrypted original). Decrypt checks the file's structure first (`EncryptedDataInfo`) and explains a non-encrypted file or one holding text/a value instead of showing the generic error.
- Suggested destinations never point to an existing file (`EncryptedFileNames.SuggestForEncryption` / `SuggestForDecryption`): decrypting next to the original gives `name (decrypted).ext`, encrypting again gives `name (2).ext.aesc`, keeping the original extension last. "Replace file?" only appears when the user picks an existing file themselves.
- The app needs the `net11.0-windows` library build; it doesn't support `EnableWindowsKeyStore=false`.
- `EnableMsixTooling` must stay `true` even though the app is unpackaged. Without it `dotnet publish` leaves out `AESCryptoManager.App.pri` and the published app crashes on start (0xC000027B in Microsoft.UI.Xaml.dll), while debug builds work.

## Build & test

- Build: `dotnet build`. Test: `dotnet test --solution AESCryptoManager.slnx`. Unity DLLs: `dotnet publish src/AESCryptoManager -f netstandard2.1 -c Release`, output in `artifacts/publish/AESCryptoManager/release_netstandard2.1/`.
- Output goes to `artifacts/` (`UseArtifactsOutput`). Restore uses only nuget.org (`nuget.config`), because the machine has a stale VS offline source that breaks restore. Package versions live in `Directory.Packages.props` (central package management).
- `Directory.Build.props` applies to every project: `LangVersion latest`, `Nullable`, `ImplicitUsings`, `TreatWarningsAsErrors`, `AnalysisLevel latest`. Fix warnings at the cause; don't suppress them to get a green build (a suppression needs a comment saying why).
- Test layout:
  - `tests/AESCryptoManager.Tests`: all shared test sources; runs against the `net11.0` and `net11.0-windows` builds (`WindowsKeyStoreTests` is `#if WINDOWS`).
  - `tests/AESCryptoManager.Tests.NetStandard`: compiles the same sources (`TESTING_NETSTANDARD` defined) against the `netstandard2.1` build (BouncyCastle backend), hosted on .NET 11. References BouncyCastle directly because NuGet resolves dependencies for the host TFM.
  - `UnityMonoSmokeTests` (in the NetStandard project) runs `tools/UnitySmoke` on Unity 6's own `mono.exe` through `tools/UnitySmoke.Host`. It uses the newest Unity Hub 6000.x editor or `UNITY_MONO_PATH`, and is Inconclusive when neither exists. `tests/AESCryptoManager.Tests/TestVectors.cs` is shared with UnitySmoke, so it must compile for netstandard2.1. IL2CPP is not covered by any automated test.
- `TestVectors.cs` holds the NIST/RFC vectors (copied from the official files) and the pinned format v1 vectors. Never regenerate the format vectors to make a failing test pass: a mismatch means the format changed.
- `tests/AESCryptoManager.App.Tests` (net11.0-windows): view-model tests through in-memory fakes (`InMemoryKeyStore`, `FakePlatform`; no registry, no UI), plus `AppLaunchTests`, which starts the real debug build and checks its window (a window opens briefly during `dotnet test`).
- App publish: `dotnet publish src/AESCryptoManager.App -c Release -r win-x64 --self-contained` (or `win-arm64`), about 175/190 MB. Before calling a publish good, run `./eng/Test-PublishedApp.ps1 -AppPath artifacts/publish/AESCryptoManager.App/release_win-x64/AESCryptoManager.App.exe`; the debug launch test can't catch publish-only problems.
- Code signing rules (SignPath Foundation terms): sign **only** binaries built from this repo by the release workflow on GitHub-hosted runners, never third-party files (runtimes, BouncyCastle, CommunityToolkit, WebView2). Every signed file must have product name `AESCryptoManager`, company `Jose Luis Guerra Infante` and the release version as product version: `Directory.Build.props` sets them, tests guard them (`FileMetadata_NamesTheProduct`, `TheAppsOwnFiles_CarryTheProductMetadata`), and `.signpath/artifact-configuration.xml` enforces them. A new binary to ship means updating that XML (and SignPath's copy), `release.yml`'s signature check, and README's "Code signing policy". Keep that README section (SignPath's exact attribution, roles, privacy sentence) and the release-notes link to it; both are SignPath requirements.
- Release: `./eng/Build-Release.ps1 -Version <semver>` builds, tests, publishes, launch-checks and packages everything into `artifacts/release/`. The release workflow only calls this script, so test changes to the release locally with it. Workflows can't run locally: keep their logic in `eng/` scripts.
- Tests write only under a unique folder in `Path.GetTempPath()` (`TempDirectory`) and delete it afterwards. Never write under the `C:\` root and never touch the registry, except `WindowsKeyStoreTests`, which uses a unique `HKCU\Software\AESCryptoManager.Tests-<guid>` key and deletes it.
- Every bug fix ships with a test that fails without the fix. For crypto changes, also check that the tests have teeth: break the code on purpose and confirm the right tests fail.
- A phase is done only when the build has 0 warnings and every test passes, with none Inconclusive on this machine. Report the actual command output; never claim green without running it.

## Known bugs in the legacy code (each has a regression test)

- Key wiping cleared `Length * 2` bytes past the end of the key → `EncryptionKeyTests.Dispose_WipesExactlyTheKeyBytes_AndNothingElse`.
- `Parallel.ForEach` shared a cipher transform and a `List<T>` across threads → `MessageTests.ConcurrentUse_IsSafe`.
- File encrypt/decrypt wrote `buffer.Length` instead of the bytes read → `StreamTests.EncryptDecrypt_RoundTripsExactly`.
- "Delete original file" deleted the whole input folder → `FileTests.FileApis_TouchOnlyTheirDestination`.
- `RegistryManager` stored raw keys as plain text → `WindowsKeyStoreTests.StoredValue_IsNotThePlainKey`.
- Fixed IV and CBC without a MAC → `MessageTests.Encrypt_SamePlaintextTwice_UsesDifferentNonces`, `MessageTests.Decrypt_DetectsEveryFlippedBit`.
- XML docs gave wrong buffer sizes ("1 MB = 100000") → the new docs use exact KiB sizes.

## Housekeeping

- Code, comments, XML docs and commit messages are in English.
- Don't edit `.idea/`, `.vs/`, `packages/`, `TestResults/`, `artifacts/`, `bin/` or `obj/`. (`packages/` and `TestResults/` are leftovers of the old 2018 tooling; deleting them is the user's call.)
- Certificates and key files (`*.pfx`, `*.snk`) are gitignored. A local developer certificate may exist on disk outside the source folders: never commit keys or certificates, never print their contents, and never delete them without asking.
