<#
.SYNOPSIS
  Writes the release notes' section on the move from Windows (run by .github/workflows/release.yml).

.DESCRIPTION
  Gives the section with the first line: the one line for an elevated Command Prompt that
  brings Move-Dhcp.ps1 of this release to %ProgramFiles%\TenkoMove, checks its SHA-256, which
  the line carries, and only then starts it. A script that is not ASCII with CRLF line ends
  stops the build: a copy pasted into a file must have the digest of the release.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Tag,
    [Parameter(Mandatory)][string]$Script
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($Tag -notmatch '^v\d+\.\d+\.\d+(-rc\.\d+)?$') { throw "the tag $Tag is not vX.Y.Z or vX.Y.Z-rc.N" }
$path = (Resolve-Path -LiteralPath $Script).Path
$text = [System.Text.Encoding]::GetEncoding(28591).GetString([System.IO.File]::ReadAllBytes($path))
if ($text -notmatch '\A(?:[\t\x20-\x7e]*\r\n)+\z') { throw "$path is not ASCII with CRLF line ends" }
$sum = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
$repository = 'https://github.com/linkztream/tenko'

# cmd fills in the two names between percent signs, so there is no other percent sign, and no
# double quote inside the command. A file that the line fetched and that differs is taken away
# again; one that was there stays. curl's 23: it cannot write.
$command = @'
$ErrorActionPreference='Stop'; $d='%ProgramFiles%\TenkoMove'; $f=$d+'\Move-Dhcp.ps1';
try {
$null=New-Item -ItemType Directory -Force $d; $new=-not (Test-Path -LiteralPath $f);
if ($new) { $c=try { curl.exe -fsSL -o $f URL; $LASTEXITCODE } catch { 1 }; if ($c -eq 23) { throw $f } }
if (-not (Test-Path -LiteralPath $f)) { 'Copy Move-Dhcp.ps1 to '+$d+' first.'; exit 1 }
$h=(Get-FileHash -LiteralPath $f).Hash;
if ($h -ne 'SUM') { if ($new) { Remove-Item -LiteralPath $f }; 'Nothing was run. The SHA-256 of Move-Dhcp.ps1 is '+$h+', and the release has SUM.'; exit 1 }
Unblock-File -LiteralPath $f
} catch { 'Open the Command Prompt as administrator. '+$_; exit 1 }
& ($PSHOME+'\powershell.exe') -NoProfile -ExecutionPolicy Bypass -File $f
'@ -replace '\r?\n', ' '
$command = $command.Replace('URL', "$repository/releases/download/$Tag/Move-Dhcp.ps1").Replace('SUM', $sum)
$first = 'set "PSModulePath=%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules" & powershell -NoProfile -Command "' + $command + '"'

Write-Output (@(
        '', '## Moving a network from two Windows DHCP servers', '',
        "Read [the page]($repository/blob/$Tag/deploy/windows/move/README.md) first, and print it for the evening. Then, on one of the two servers, open the Command Prompt as administrator and paste this line. It checks the file and starts the guide, which asks before it changes anything:", '',
        '```bat', $first, '```', '',
        "The server does not reach this page: copy ``Move-Dhcp.ps1`` of this release to ``C:\Program Files\TenkoMove`` first. Its SHA-256 is ``$($sum.ToLowerInvariant())``.", '',
        "The line says that the SHA-256 is another one: another version is in that folder already. No move is open: ``del `"C:\Program Files\TenkoMove\Move-Dhcp.ps1`"``, and paste the line again. A move is open: read [Start on the page]($repository/blob/$Tag/deploy/windows/move/README.md#start) first."
    ) -join "`n")
