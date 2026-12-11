# The takeover script's part of the DHCP mirror installer's privilege boundary: the script
# installs and removes the exporter on a member server through the installer, elevated, and
# protects its own folders there. Nothing it runs may go through the folder the exporter's
# account writes (<DataDir>\state).
#
# Row | Given / action / expected | Test | Runs
# 19 | the remove block, the installer exits non-zero / undo / throws with the installer's
#    | message | 'stops the scripted removal when the installer fails...' | everywhere the
#    | suite runs
# 20 | the script's icacls on takeover\mirror with a junction in state / the remote folder
#    | block / the canary's list unchanged | 'protects its folders without reaching through a
#    | data directory...' | Windows, elevated. Proved from the canary's owner and access list,
#    | read before and after; the data directory is protected as the installer makes it.
# 21 | the install and remove blocks / run / no path under state is tested; stored and pending
#    | come from the installer's result | 'looks at no path in the exporter''s state' (parsed)
#    | | everywhere. "Stored and pending come from the installer's result": UNTESTABLE as
#    | written, the contract does not say how the installer hands its result back.
# 20 | also with state itself a junction to the canary | the same test, second case
# 30 | the install and remove blocks / parsed / their results carry no Pending, and no caller
#    | reads one | 'hands back no pending flag' | everywhere
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'test helpers on a test folder')]
param()

BeforeDiscovery {
    $windows = $env:OS -eq 'Windows_NT'
    $elevated = $windows -and ([System.Security.Principal.WindowsPrincipal]::new([System.Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($windows -and -not $elevated) { Write-Warning 'Boundary.Tests: this process is not elevated, so the tests marked "elevated" are skipped (setting an owner needs it).' }
}

BeforeAll {
    . (Join-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..') -ChildPath 'Tenko-Takeover.ps1')
}

Describe 'The exporter blocks and the installer''s result' {
    It 'looks at no path in the exporter''s state' {
        foreach ($name in 'InstallExporter', 'RemoveExporter') {
            $found = @($script:TkRemote[$name].Ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $node -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true) |
                    Where-Object { $_.Value -match '(?i)(^|[\\/])state([\\/]|$)' } | ForEach-Object { $_.Extent.Text })
            $found | Should -BeNullOrEmpty -Because "$name runs elevated and the account writes in state"
        }
    }

    It 'hands back no pending flag' {
        foreach ($name in 'InstallExporter', 'RemoveExporter') {
            $keys = @($script:TkRemote[$name].Ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.HashtableAst] }, $true) |
                    ForEach-Object { $_.KeyValuePairs } | ForEach-Object { $_.Item1.Extent.Text })
            $keys | Should -Not -Contain 'Pending' -Because "$name has no pending token to report"
        }
        $source = [System.IO.File]::ReadAllText((Join-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..') -ChildPath 'Tenko-Takeover.ps1'))
        $source | Should -Not -Match '\$result\.Pending' -Because 'no caller reads a pending flag from the exporter blocks'
    }

    It 'stops the scripted removal when the installer fails, with the installer''s message' {
        $dir = Join-Path $TestDrive 'failing-remove'
        $data = Join-Path $dir 'data'
        [void](New-Item -ItemType Directory -Path $data -Force)
        # The installer's parameters, failing as it reports a failure: an error record, then exit 1.
        $failing = @(
            '[CmdletBinding(SupportsShouldProcess)]'
            'param([string]$Url, [string]$MirrorId, [string]$Fingerprint, [string]$Account, [pscredential]$Credential, [securestring]$Token, [string]$TaskName, [string]$TaskPath,'
            '    [string]$DataDir, [string]$InstallDir, [string]$ComputerName, [switch]$SkipDryRun, [switch]$Remove)'
            'Write-Error -Message ''Install-TenkoDhcpMirror: the task could not be removed'' -ErrorAction Continue'
            'exit 1'
        )
        Set-Content -LiteralPath (Join-Path $dir 'Install-TenkoDhcpMirror.ps1') -Value $failing -Encoding ASCII
        $digest = (Get-FileHash -LiteralPath (Join-Path $dir 'Install-TenkoDhcpMirror.ps1') -Algorithm SHA256).Hash
        { & $script:TkRemote.RemoveExporter $dir 'Tenko DHCP mirror dc1' $data $digest 2>$null } | Should -Throw '*the task could not be removed*'
    }
}

Describe 'The remote folder block on a real file system (elevated)' -Skip:(-not $elevated) {
    BeforeAll {
        function New-SecuredDirectory {
            param([string]$Path, [string]$Sddl)
            $security = [System.Security.AccessControl.DirectorySecurity]::new()
            $security.SetSecurityDescriptorSddlForm($Sddl)
            if ($PSVersionTable.PSEdition -eq 'Desktop') { [void][System.IO.Directory]::CreateDirectory($Path, $security) }
            else { [void][System.IO.FileSystemAclExtensions]::CreateDirectory($security, $Path) }
            return $Path
        }
        function Get-Shape {
            # Every entry below a path without following a link, with its owner and access list.
            param([string]$Path)
            $rows = @(". $((Get-Acl -LiteralPath $Path).Sddl)")
            foreach ($entry in [System.IO.DirectoryInfo]::new($Path).GetFileSystemInfos()) {
                if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { $rows += "$($entry.Name) link"; continue }
                $rows += "$($entry.Name) $((Get-Acl -LiteralPath $entry.FullName).Sddl)"
            }
            return ($rows | Sort-Object)
        }
        function Remove-TestTree {
            # Removes a link itself and never what it points to.
            param([string]$Path)
            try { $attributes = [System.IO.File]::GetAttributes($Path) } catch { return }
            if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { [System.IO.Directory]::Delete($Path); return }
            if (($attributes -band [System.IO.FileAttributes]::Directory) -eq 0) { [System.IO.File]::SetAttributes($Path, 'Normal'); [System.IO.File]::Delete($Path); return }
            foreach ($entry in [System.IO.DirectoryInfo]::new($Path).GetFileSystemInfos()) { Remove-TestTree $entry.FullName }
            [System.IO.Directory]::Delete($Path)
        }
    }

    BeforeEach {
        # A folder only SYSTEM and Administrators may write, standing for ...\Program Files\Tenko.
        $root = New-SecuredDirectory -Path (Join-Path ($env:SystemDrive + '\') ('tenko-boundary-' + [guid]::NewGuid().ToString('N'))) -Sddl 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
    }

    AfterEach { Remove-TestTree $root }

    It 'protects its folders without reaching through a data directory into <Case>' -ForEach @(
        @{ Case = 'a link in state'; StateIsLink = $false }
        @{ Case = 'a state that is itself a link'; StateIsLink = $true }
    ) {
        $account = 'S-1-5-21-1-2-3-1200'
        $mirror = Join-Path (Join-Path $root 'takeover') 'mirror'
        foreach ($level in (Split-Path -Parent $mirror), $mirror) { [void](New-SecuredDirectory -Path $level -Sddl 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)') }
        # The data directory and state as the installer makes them.
        $data = New-SecuredDirectory -Path (Join-Path $mirror 'dhcp1') -Sddl "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;$account)"
        $state = Join-Path $data 'state'
        # The canary inherits its list, so that a change that follows a link shows on it: from
        # its own parent it inherits read for Users, which the script's list would replace.
        $canaryParent = New-SecuredDirectory -Path (Join-Path $root 'home') -Sddl 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)'
        $canary = New-SecuredDirectory -Path (Join-Path $canaryParent 'canary') -Sddl 'O:BA'
        [System.IO.File]::WriteAllText((Join-Path $canary 'keep.txt'), 'canary')
        if ($StateIsLink) {
            [void](New-Item -ItemType Junction -Path $state -Target $canary)
        } else {
            [void](New-SecuredDirectory -Path $state -Sddl "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200af;;;$account)(A;OICIIO;0x1301bf;;;$account)")
            [void](New-Item -ItemType Junction -Path (Join-Path $state 'link') -Target $canary)
        }
        (Get-Acl -LiteralPath $canary).Sddl | Should -Match '\(A;OICIID;0x1200a9;;;BU\)' -Because 'the canary inherits read for Users'
        $canaryBefore = Get-Shape $canary
        $dataBefore = (Get-Acl -LiteralPath $data).Sddl
        $stateBefore = $(if ($StateIsLink) { 'link' } else { Get-Shape $state })
        & $script:TkRemote.ProtectDirectory $root @('takeover', 'mirror')
        Get-Shape $canary | Should -Be $canaryBefore
        (Get-Acl -LiteralPath $data).Sddl | Should -Be $dataBefore -Because 'the protected data directory stops the change'
        $stateAfter = $(if (-not $StateIsLink) { Get-Shape $state } elseif ([string](Get-Item -LiteralPath $state -Force).Attributes -match 'ReparsePoint') { 'link' } else { 'not a link' })
        $stateAfter | Should -Be $stateBefore
    }
}
