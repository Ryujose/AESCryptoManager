# Third-party notices

AESCryptoManager is licensed under the MIT License (see `LICENSE`). Its release downloads also contain the
third-party components below, each under its own license. The source code and the NuGet package
redistribute none of them; the NuGet package only references BouncyCastle.Cryptography (netstandard2.1) and
System.Security.Cryptography.ProtectedData (net11.0-windows) as dependencies.

## Unity zip

### BouncyCastle.Cryptography 2.7.0

```
MIT License (https://opensource.org/licenses/MIT)

Copyright (c) 2000-2026 The Legion of the Bouncy Castle Inc. (https://www.bouncycastle.org).

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
associated documentation files (the "Software"), to deal in the Software without restriction,
including without limitation the rights to use, copy, modify, merge, publish, distribute,
sub license, and/or sell copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions: The above copyright notice and this
permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT
NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT
OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```

## Desktop app zips (x64 and ARM64)

The app is self-contained and published with Native AOT: the .NET runtime and the .NET libraries it uses are
compiled into `AESCryptoManager.App.exe`, and the native runtimes it needs are files in its folder:

| Component | In the app | License |
|---|---|---|
| .NET 11 runtime | compiled into `AESCryptoManager.App.exe` | MIT License, Copyright (c) .NET Foundation and Contributors: https://github.com/dotnet/runtime/blob/main/LICENSE.TXT |
| CommunityToolkit.Mvvm 8.4.2 | compiled into `AESCryptoManager.App.exe` | MIT License, Copyright (c) .NET Foundation and Contributors: https://github.com/CommunityToolkit/dotnet/blob/main/License.md |
| Windows App SDK 2.7.0 runtime (WinUI 3) | `Microsoft.UI.*`, `Microsoft.WindowsAppRuntime.*`, `Microsoft.Windows.*` and related files; its .NET projection is compiled into `AESCryptoManager.App.exe` | Microsoft Software License Terms for the Microsoft Windows App SDK, which permit redistributing the runtime with an app: https://www.nuget.org/packages/Microsoft.WindowsAppSDK.WinUI/2.7.0/License |
| Windows SDK projection for .NET (`Microsoft.Windows.SDK.NET`, `WinRT.Runtime`) | compiled into `AESCryptoManager.App.exe` | Microsoft Windows SDK license: https://aka.ms/WinSDKLicenseURL |
| WebView2 loader (Microsoft.Web.WebView2 1.0.3719.77) | `WebView2Loader.dll` and `Microsoft.Web.WebView2.*` files | BSD-style license, reproduced below |

### Microsoft.Web.WebView2 1.0.3719.77

```
Copyright (C) Microsoft Corporation. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * The name of Microsoft Corporation, or the names of its contributors
may not be used to endorse or promote products derived from this
software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

When a dependency is added or upgraded, update this file (see CLAUDE.md).
