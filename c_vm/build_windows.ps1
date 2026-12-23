# Native Windows build for the CHROMA v0.3.5 C VM.
# Usage: powershell -File c_vm\build_windows.ps1
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Vcvars = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
$OpenSslInc = "C:\Program Files\OpenSSL-Win64\include"
$OpenSslLib = "C:\Program Files\OpenSSL-Win64\lib\VC\x64\MD"
$Clang = "C:\Program Files\LLVM\bin\clang.exe"
$Src = @(
    "sha256.c", "ppmc.c", "json_canon.c", "uni_norm.c", "chrm.c", "chrm_verify.c", "guard.c",
    "replay_store.c", "policy.c", "owner_ed25519.c", "chroma_rt.c", "chroma_exec.c",
    "chroma_vm.c", "chroma_win.c"
)

function Invoke-Vc([string]$Command) {
    $bat = Join-Path $env:TEMP "chroma_vc_build.bat"
    $lines = @(
        "@echo off",
        "call `"$Vcvars`" >nul",
        "cd /d `"$Root`"",
        $Command
    )
    [IO.File]::WriteAllLines($bat, $lines)
    cmd.exe /c "`"$bat`""
    if ($LASTEXITCODE -ne 0) { throw "build failed: $Command" }
}

$srcList = ($Src -join " ")
$msvcProd = "cl /nologo /W4 /WX /O2 /std:c11 /D_CRT_SECURE_NO_WARNINGS /I`"$OpenSslInc`" /Fe:chroma_vm.exe $srcList /link /LIBPATH:`"$OpenSslLib`" libcrypto.lib bcrypt.lib shell32.lib"
$msvcHooks = "cl /nologo /W4 /WX /O2 /std:c11 /D_CRT_SECURE_NO_WARNINGS /DCHROMA_TEST_HOOKS /I`"$OpenSslInc`" /Fe:chroma_vm_hooks.exe $srcList /link /LIBPATH:`"$OpenSslLib`" libcrypto.lib bcrypt.lib shell32.lib"
$msvcAsan = "cl /nologo /W4 /WX /Od /Zi /std:c11 /fsanitize=address /D_CRT_SECURE_NO_WARNINGS /I`"$OpenSslInc`" /Fe:chroma_vm_asan_real.exe $srcList /link /LIBPATH:`"$OpenSslLib`" libcrypto.lib bcrypt.lib shell32.lib"
$msvcLaunch = "cl /nologo /W4 /WX /O2 /D_CRT_SECURE_NO_WARNINGS /Fe:chroma_vm_asan.exe asan_launch.c"
$BcryptLib = "C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64\bcrypt.lib"
$clangProd = "`"$Clang`" -std=c99 -Wall -Wextra -Werror -O2 -D_CRT_SECURE_NO_WARNINGS -I`"$OpenSslInc`" -o chroma_vm_clang.exe $srcList `"$OpenSslLib\libcrypto.lib`" `"$BcryptLib`" -lshell32"
$clangAsan = "`"$Clang`" -std=c99 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined -D_CRT_SECURE_NO_WARNINGS -I`"$OpenSslInc`" -o chroma_vm_clang_asan.exe $srcList `"$OpenSslLib\libcrypto.lib`" `"$BcryptLib`" -lshell32"

Write-Host "== MSVC production =="
Invoke-Vc $msvcProd
Write-Host "== MSVC test hooks =="
Invoke-Vc $msvcHooks
Write-Host "== MSVC ASan =="
Invoke-Vc $msvcAsan
Write-Host "== MSVC ASan launcher =="
Invoke-Vc $msvcLaunch
Write-Host "== clang production =="
Invoke-Vc $clangProd
Write-Host "== clang ASan+UBSan =="
Invoke-Vc $clangAsan

Copy-Item -Force (Join-Path $Root "chroma_vm.exe") (Join-Path $Root "chroma_vm")
Copy-Item -Force (Join-Path $Root "chroma_vm_hooks.exe") (Join-Path $Root "chroma_vm_hooks")
Copy-Item -Force (Join-Path $Root "chroma_vm_asan.exe") (Join-Path $Root "chroma_vm_asan")
Copy-Item -Force (Join-Path $Root "chroma_vm_asan_real.exe") (Join-Path $Root "chroma_vm_asan_real")
Write-Host "builds OK"
