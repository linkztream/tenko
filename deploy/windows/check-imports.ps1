<#
.SYNOPSIS
Fails when a Windows executable imports a C runtime DLL.

.DESCRIPTION
A clean Windows Server has no Visual C++ redistributable, so an executable that imports
VCRUNTIME140.dll does not start there (STATUS_DLL_NOT_FOUND, 0xc0000135); GitHub's runner
images have the redistributable and hide it. Tenko links the C runtime statically
(`.cargo/config.toml`), so its executables import no C runtime at all: neither a DLL of the
redistributable nor the universal C runtime (ucrtbase.dll, api-ms-win-crt-*), whose import
would mean a partly dynamic link. Windows' own API sets (api-ms-win-core-*) are allowed.

Reads the import table of the PE file itself: no Visual Studio tools are needed.

  pwsh -File deploy\windows\check-imports.ps1 -Binary target\release\tenko.exe

.PARAMETER Binary
The 64-bit executable to check.
#>
[CmdletBinding()]
param([Parameter(Mandatory)] [string] $Binary)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$bytes = [System.IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $Binary).Path)
$pe = [BitConverter]::ToInt32($bytes, 0x3C)
if ([BitConverter]::ToUInt32($bytes, $pe) -ne 0x4550 -or [BitConverter]::ToUInt16($bytes, $pe + 24) -ne 0x20B) {
    throw "$Binary is not a 64-bit PE file"
}
$sectionCount = [BitConverter]::ToUInt16($bytes, $pe + 6)
$optional = $pe + 24
$sections = $optional + [BitConverter]::ToUInt16($bytes, $pe + 20)

# The file offset of a relative virtual address, through the section that holds it.
function ConvertTo-Offset([uint32] $Rva) {
    for ($i = 0; $i -lt $sectionCount; $i++) {
        $s = $sections + 40 * $i
        $va = [BitConverter]::ToUInt32($bytes, $s + 12)
        $size = [Math]::Max([BitConverter]::ToUInt32($bytes, $s + 8), [BitConverter]::ToUInt32($bytes, $s + 16))
        if ($Rva -ge $va -and $Rva -lt $va + $size) { return $Rva - $va + [BitConverter]::ToUInt32($bytes, $s + 20) }
    }
    throw "$Binary has no section for the address 0x$($Rva.ToString('x'))"
}

# Data directory 1 of a PE32+ optional header is the import table: 20-byte descriptors, the
# name's address at +12, ended by a descriptor of zeros.
$imports = [System.Collections.Generic.List[string]]::new()
$descriptor = ConvertTo-Offset ([BitConverter]::ToUInt32($bytes, $optional + 120))
while ([BitConverter]::ToUInt32($bytes, $descriptor + 12) -ne 0) {
    $name = ConvertTo-Offset ([BitConverter]::ToUInt32($bytes, $descriptor + 12))
    $end = [Array]::IndexOf($bytes, [byte]0, $name)
    $imports.Add([System.Text.Encoding]::ASCII.GetString($bytes, $name, $end - $name))
    $descriptor += 20
}
Write-Host "$Binary imports: $($imports -join ', ')"

# Every Rust executable imports kernel32.dll; a list without it means the reader is wrong.
if ($imports -notcontains 'kernel32.dll') { throw "the import table of $Binary was not read: kernel32.dll is missing" }
$runtime = @($imports | Where-Object { $_ -match '^((vcruntime|msvcp|msvcr|concrt|vccorlib|vcomp)\d|api-ms-win-crt-|ucrtbase)' })
if ($runtime.Count -gt 0) {
    throw "$Binary imports the C runtime DLLs $($runtime -join ', '); VCRUNTIME and MSVCP come only with the Visual C++ redistributable, which a clean Windows does not have. Build it with the static C runtime of .cargo/config.toml"
}
