# The install script (exit check E72): the checks on its inputs, what it writes, and the
# task it registers under the given account. The ScheduledTasks cmdlets are stubs here
# (they declare the cmdlets' parameters and use none, hence the two suppressions); the
# token's DPAPI round trip runs on Windows only.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'stubs of the ScheduledTasks cmdlets')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingUsernameAndPasswordParams', '', Justification = 'Register-ScheduledTask takes -User and -Password')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '', Justification = 'Register-ScheduledTask takes -Password as text')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'stubs of the New-ScheduledTask* cmdlets')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'the stubs carry the names of the ScheduledTasks cmdlets so the installer can be exercised without the module; on Windows PowerShell the rule counts them as built in')]
param()

BeforeAll {
    . (Join-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..') -ChildPath 'Install-TenkoDhcpMirror.ps1')
    $password = ConvertTo-SecureString -String 'a-long-random-password' -AsPlainText -Force
    $credential = [pscredential]::new('CORP\svc-tenko-mirror', $password)

    function New-ScheduledTaskAction { param($Execute, $Argument) return [pscustomobject]@{ Execute = $Execute; Argument = $Argument } }
    function New-ScheduledTaskTrigger { param([switch]$Once, $At, $RepetitionInterval) return [pscustomobject]@{ At = $At; Interval = $RepetitionInterval } }
    function New-ScheduledTaskSettingsSet { param($MultipleInstances, $ExecutionTimeLimit, [switch]$StartWhenAvailable, [switch]$AllowStartIfOnBatteries, [switch]$DontStopIfGoingOnBatteries, [switch]$DontStopOnIdleEnd, $Compatibility) return [pscustomobject]@{ MultipleInstances = $MultipleInstances; ExecutionTimeLimit = $ExecutionTimeLimit } }
    function New-ScheduledTaskPrincipal { param($UserId, $LogonType, $RunLevel) return [pscustomobject]@{ UserId = $UserId; LogonType = $LogonType; RunLevel = $RunLevel } }
    function Get-ScheduledTask { [CmdletBinding()] param($TaskName, $TaskPath) }
    function Unregister-ScheduledTask { [CmdletBinding(SupportsShouldProcess)] param($TaskName, $TaskPath) if ($PSCmdlet.ShouldProcess($TaskName)) { $null = $TaskPath } }
    function Register-ScheduledTask { param($TaskName, $TaskPath, $Action, $Trigger, $Settings, $Principal, $User, $Password, $RunLevel) }
    function Start-ScheduledTask { param($TaskName, $TaskPath) }
    function Stop-ScheduledTask { [CmdletBinding()] param($TaskName, $TaskPath) }
    function Get-ScheduledTaskInfo { param($TaskName, $TaskPath) }
}

Describe 'The inputs' {
    It 'takes the controller as host and port over https only' {
        Test-ControllerUrl 'https://tenko1.corp.example.test:8443/' | Should -Be 'https://tenko1.corp.example.test:8443'
        Test-ControllerUrl 'https://192.0.2.53:8443' | Should -Be 'https://192.0.2.53:8443'
        { Test-ControllerUrl 'http://tenko1.corp.example.test:8443' } | Should -Throw '*https://*'
        { Test-ControllerUrl 'https://tenko1.corp.example.test:8443/api/v1' } | Should -Throw '*path*'
        { Test-ControllerUrl 'https://user:secret@tenko1.corp.example.test' } | Should -Throw '*credentials*'
    }

    It 'stores the fingerprint as colon-separated uppercase pairs' {
        ConvertTo-FingerprintText ('ab' * 32) | Should -Be (('AB:' * 31) + 'AB')
        ConvertTo-FingerprintText ('AB:' * 31 + 'AB') | Should -Be (('AB:' * 31) + 'AB')
        { ConvertTo-FingerprintText 'ABCD' } | Should -Throw '*64 hexadecimal*'
    }

    It 'checks the mirror id' {
        Test-MirrorId '01JC3V9Q7E' | Should -Be '01JC3V9Q7E'
        { Test-MirrorId 'a b' } | Should -Throw
        { Test-MirrorId '' } | Should -Throw
    }

    It 'takes a group managed service account without a credential and a user with one' {
        $gmsa = Test-AccountName -Account 'CORP\gmsa-mirror$'
        $gmsa.gmsa | Should -BeTrue
        $user = Test-AccountName -Account 'CORP\svc-tenko-mirror' -Credential $credential
        $user.gmsa | Should -BeFalse
        { Test-AccountName -Account 'CORP\svc-tenko-mirror' } | Should -Throw '*-Credential*'
        { Test-AccountName -Account 'CORP\gmsa-mirror$' -Credential $credential } | Should -Throw '*no password*'
        { Test-AccountName -Account 'svc-tenko-mirror' } | Should -Throw '*DOMAIN\name*'
        { Test-AccountName -Account 'CORP\other' -Credential $credential } | Should -Throw '*not for*'
    }

    It 'takes the DHCP server to read as a fully qualified name only, lowercase' {
        Test-ComputerName 'DHCP1.corp.example.test' | Should -Be 'dhcp1.corp.example.test'
        foreach ($bad in 'dhcp1', '192.0.2.10', 'dhcp1.corp.example.test;calc', 'dhcp1 .corp.example.test', '"dhcp1".corp.example.test', 'dhcp1.corp.example.test"', '') {
            { Test-ComputerName $bad } | Should -Throw '*not a fully qualified host name*'
        }
    }

    It 'names one task and one data directory per DHCP server' {
        $server = 'dhcp1.corp.example.test'
        # %ProgramFiles% exists on Windows only, where the install runs.
        $saved = $env:ProgramFiles
        if (-not $env:ProgramFiles) { $env:ProgramFiles = $TestDrive }
        Get-DefaultTaskName | Should -Be 'Tenko DHCP mirror'
        Get-DefaultTaskName -ComputerName $server | Should -Be 'Tenko DHCP mirror dhcp1.corp.example.test'
        Get-DefaultDataDir | Should -Be (Join-Path (Join-Path (Join-Path $env:ProgramFiles 'Tenko') 'mirror') 'local')
        Get-DefaultDataDir -ComputerName $server | Should -Be (Join-Path (Join-Path (Join-Path $env:ProgramFiles 'Tenko') 'mirror') 'dhcp1.corp.example.test')
        $env:ProgramFiles = $saved
    }
}

Describe 'What the install writes' {
    It 'writes a configuration the exporter reads' {
        $text = Get-MirrorConfigText -Url 'https://tenko1.corp.example.test:8443' -MirrorId '01JC3V9Q7E' -Fingerprint (('AB:' * 31) + 'AB')
        $config = $text | ConvertFrom-Json
        $config.url | Should -Be 'https://tenko1.corp.example.test:8443'
        $config.mirror | Should -Be '01JC3V9Q7E'
        $config.fingerprint | Should -Be (('AB:' * 31) + 'AB')
        $config.PSObject.Properties.Name | Should -Not -Contain 'computer'
        $server = 'dhcp1.corp.example.test'
        $text = Get-MirrorConfigText -Url 'https://tenko1.corp.example.test:8443' -MirrorId '01JC3V9Q7E' -Fingerprint (('AB:' * 31) + 'AB') -ComputerName $server
        ($text | ConvertFrom-Json).computer | Should -Be 'dhcp1.corp.example.test'
    }

    It 'leaves the token as token.pending for the first run' {
        $dir = Join-Path $TestDrive 'data'
        [void](New-Item -ItemType Directory -Path $dir -Force)
        $path = Write-PendingToken -Dir $dir -Token (ConvertTo-SecureString -String 'tnk-mirror-token' -AsPlainText -Force)
        $path | Should -Be (Join-Path $dir 'token.pending')
        Get-Content -LiteralPath $path -Raw | Should -Be 'tnk-mirror-token'
        { Write-PendingToken -Dir $dir -Token (ConvertTo-SecureString -String 'two words' -AsPlainText -Force) } | Should -Throw '*whitespace*'
        { Write-PendingToken -Dir $dir -Token (ConvertTo-SecureString -String ' ' -AsPlainText -Force) } | Should -Throw '*empty*'
        { Write-PendingToken -Dir $dir -Token (ConvertTo-SecureString -String ('tnk-' + [char]0xE9) -AsPlainText -Force) } | Should -Throw '*ASCII*'
    }

    It 'writes the token from the secure string''s characters, never through a cmdlet parameter' {
        Mock Set-Content { throw 'the token went through Set-Content' }
        Mock Add-Content { throw 'the token went through Add-Content' }
        Mock Out-File { throw 'the token went through Out-File' }
        $dir = Join-Path $TestDrive 'bytes'
        [void](New-Item -ItemType Directory -Path $dir -Force)
        $path = Write-PendingToken -Dir $dir -Token (ConvertTo-SecureString -String 'tnkc_AbC-123' -AsPlainText -Force)
        [System.IO.File]::ReadAllBytes($path) | Should -Be ([System.Text.Encoding]::ASCII.GetBytes('tnkc_AbC-123'))
    }

    It 'stores the token with DPAPI for the account on the first run and leaves the plain file to the install' -Skip:($env:OS -ne 'Windows_NT') {
        . (Join-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..') -ChildPath 'Tenko-DhcpMirror.ps1')
        $data = Join-Path $TestDrive 'dpapi'
        $dir = Join-Path $data 'state'
        [void](New-Item -ItemType Directory -Path $dir -Force)
        $pending = Join-Path $data 'token.pending'
        Write-MirrorState -Dir $dir -LastSequence ([uint64]::MaxValue)
        [void](Write-PendingToken -Dir $data -Token (ConvertTo-SecureString -String 'tnk-mirror-token' -AsPlainText -Force))
        Save-PendingToken -Pending $pending -Dir $dir | Should -BeTrue
        Test-Path -LiteralPath $pending | Should -BeTrue -Because 'the account cannot delete it; the install does'
        (Read-MirrorState -Dir $dir).last_sequence | Should -Be 0 -Because 'a new token starts a new series'
        $stored = Get-Content -LiteralPath (Join-Path $dir 'token.dpapi') -Raw
        $stored | Should -Not -Match 'tnk-mirror-token'
        ConvertFrom-SecureToken (Read-MirrorToken -Dir $dir) | Should -Be 'tnk-mirror-token'
        [System.IO.File]::Delete($pending)
        Save-PendingToken -Pending $pending -Dir $dir | Should -BeFalse
    }

    It 'runs the exporter without a profile, non-interactively, from the installed path' {
        $arguments = Get-TaskArgumentText -ScriptPath 'C:\Program Files\Tenko\mirror\Tenko-DhcpMirror.ps1'
        $arguments | Should -Match '-NoProfile'
        $arguments | Should -Match '-NonInteractive'
        $arguments | Should -Match '-File "C:\\Program Files\\Tenko\\mirror\\Tenko-DhcpMirror\.ps1"'
        $arguments | Should -Not -Match '-Once'
    }

    It 'points the task at its own configuration, which names the server; the name is never on the command line' {
        $arguments = Get-TaskArgumentText -ScriptPath 'C:\Program Files\Tenko\mirror\Tenko-DhcpMirror.ps1' -ConfigPath 'C:\Program Files\Tenko\mirror\dhcp1.corp.example.test\config.json'
        $arguments | Should -Match '-File "C:\\Program Files\\Tenko\\mirror\\Tenko-DhcpMirror\.ps1" -ConfigPath "C:\\Program Files\\Tenko\\mirror\\dhcp1\.corp\.example\.test\\config\.json"$'
        $arguments | Should -Not -Match '-ComputerName'
    }
}

Describe 'The task' {
    BeforeAll {
        $calls = @{}
        Mock Register-ScheduledTask {
            $calls.register = @{ TaskName = $TaskName; TaskPath = $TaskPath; Action = $Action; Trigger = $Trigger; Settings = $Settings; Principal = $Principal; User = $User; Password = $Password; RunLevel = $RunLevel }
            [pscustomobject]@{ TaskName = $TaskName; State = 'Ready' }
        }
        Mock Unregister-ScheduledTask { $calls.unregister = @{ TaskName = $TaskName; TaskPath = $TaskPath } }
    }

    It 'is registered every minute under a user account with its password, no highest privileges, one instance at a time' {
        Mock Get-ScheduledTask { $null }
        $calls.Clear()
        $task = Register-MirrorTask -TaskName 'Tenko DHCP mirror' -TaskPath '\Tenko\' -PowerShell 'powershell.exe' -ScriptPath 'C:\x\Tenko-DhcpMirror.ps1' `
            -AccountInfo @{ name = 'CORP\svc-tenko-mirror'; gmsa = $false } -Credential $credential
        $task.TaskName | Should -Be 'Tenko DHCP mirror'
        $calls.ContainsKey('unregister') | Should -BeFalse
        $registered = $calls.register
        $registered.User | Should -Be 'CORP\svc-tenko-mirror'
        $registered.Password | Should -Be 'a-long-random-password'
        $registered.RunLevel | Should -Be 'Limited'
        $registered.Principal | Should -BeNullOrEmpty
        $registered.Trigger.Interval.TotalSeconds | Should -Be 60
        $registered.Settings.MultipleInstances | Should -Be 'IgnoreNew'
        $registered.Settings.ExecutionTimeLimit.TotalMinutes | Should -Be 5
        $registered.Action.Execute | Should -Be 'powershell.exe'
        $registered.Action.Argument | Should -Match '-NonInteractive'
        $registered.TaskPath | Should -Be '\Tenko\'
    }

    It 'is registered under a group managed service account through a principal without a password, replacing an existing task' {
        Mock Get-ScheduledTask { [pscustomobject]@{ TaskName = $TaskName; State = 'Ready' } }
        $calls.Clear()
        [void](Register-MirrorTask -TaskName 'Tenko DHCP mirror' -TaskPath '\Tenko\' -PowerShell 'pwsh.exe' -ScriptPath 'C:\x\Tenko-DhcpMirror.ps1' `
                -AccountInfo @{ name = 'CORP\gmsa-mirror$'; gmsa = $true })
        $calls.unregister.TaskName | Should -Be 'Tenko DHCP mirror'
        $registered = $calls.register
        $registered.Principal.UserId | Should -Be 'CORP\gmsa-mirror$'
        $registered.Principal.LogonType | Should -Be 'Password'
        $registered.Principal.RunLevel | Should -Be 'Limited'
        $registered.User | Should -BeNullOrEmpty
        $registered.Password | Should -BeNullOrEmpty
        $registered.Action.Execute | Should -Be 'pwsh.exe'
    }
}

Describe 'Two DHCP servers read from one host' {
    # The whole install with the ScheduledTasks stubs, the account, the owners and the access
    # lists left out (Windows only; each has its own test in Boundary.Tests.ps1), the task's
    # runs played at its start by copying token.pending to state\token.dpapi, or by emptying
    # state when the install asks it to forget, and their outcome read from $script:TaskInfo.
    BeforeAll {
        $script:WaitSeconds = 1
        $script:TaskInfo = { [pscustomobject]@{ LastRunTime = (Get-Date).AddMinutes(10); LastTaskResult = [uint32]0 } }
        $tasks = @{}
        $dryRuns = [System.Collections.Generic.List[string]]::new()
        $installDir = Join-Path $TestDrive 'install'
        $sourceDir = Join-Path $PSScriptRoot '..'
        Mock Resolve-AccountSid { 'S-1-5-21-1-2-3-1200' }
        Mock Protect-ExporterFile {}
        Mock Get-MissingLevel { if (-not (Test-Path -LiteralPath $Path)) { $Path } }
        Mock Initialize-TrustedDirectory { [void](New-Item -ItemType Directory -Path $Path) }
        Mock Get-ScheduledTask {
            if ($TaskName) { if ($tasks.ContainsKey($TaskName)) { $tasks[$TaskName] } }
            else { @($tasks.Values) }
        }
        Mock Register-ScheduledTask {
            $tasks[$TaskName] = [pscustomobject]@{ TaskName = $TaskName; TaskPath = $TaskPath; State = 'Ready'; Actions = @([pscustomobject]@{ Arguments = $Action.Argument }) }
            $tasks[$TaskName]
        }
        Mock Unregister-ScheduledTask { $tasks.Remove($TaskName) }
        Mock Start-ScheduledTask {
            $data = Join-Path $TestDrive $TaskName.Substring('Tenko DHCP mirror '.Length)
            $state = Join-Path $data 'state'
            if (Test-Path -LiteralPath (Join-Path $data 'forget')) { Get-ChildItem -LiteralPath $state | Remove-Item }
            elseif (Test-Path -LiteralPath (Join-Path $data 'token.pending')) { Copy-Item -LiteralPath (Join-Path $data 'token.pending') -Destination (Join-Path $state 'token.dpapi') -Force }
        }
        Mock Get-ScheduledTaskInfo { & $script:TaskInfo }
        # The dry run, called as the interpreter would be.
        function Invoke-FakeExporter { $dryRuns.Add(($args -join ' ')); $global:LASTEXITCODE = 0; '{"dhcp":{"scopes":[],"leases":[]},"losses":{"entries":[]}}' }
        function Install-Server {
            param([string]$Server, [string]$Token, [switch]$SkipDryRun)
            $install = @{
                Url = 'https://tenko1.corp.example.test:8443'; MirrorId = "m-$($Server.Split('.')[0])"; Fingerprint = ('ab' * 32)
                Account = 'CORP\gmsa-mirror$'; PowerShell = 'Invoke-FakeExporter'; InstallDir = $installDir
                DataDir = Join-Path $TestDrive $Server; TaskName = (Get-DefaultTaskName -ComputerName $Server); TaskPath = '\Tenko\'
                SourceDir = $sourceDir; ComputerName = $Server; SkipDryRun = $SkipDryRun
            }
            if ($Token) { $install.Token = ConvertTo-SecureString -String $Token -AsPlainText -Force }
            Install-Mirror @install 6>$null
        }
    }

    It 'gives each server a task and a data directory of its own, the server named in its configuration only' {
        [void](Install-Server -Server 'dhcp1.corp.example.test' -Token 'tnk_one' -SkipDryRun)
        [void](Install-Server -Server 'dhcp2.corp.example.test' -Token 'tnk_two' -SkipDryRun)
        @($tasks.Keys | Sort-Object) | Should -Be @('Tenko DHCP mirror dhcp1.corp.example.test', 'Tenko DHCP mirror dhcp2.corp.example.test')
        foreach ($server in 'dhcp1.corp.example.test', 'dhcp2.corp.example.test') {
            $config = Join-Path (Join-Path $TestDrive $server) 'config.json'
            (Get-Content -LiteralPath $config -Raw | ConvertFrom-Json).computer | Should -Be $server
            $task = $tasks["Tenko DHCP mirror $server"]
            $task.Actions[0].Arguments | Should -BeLike "*-ConfigPath `"$config`""
            $task.Actions[0].Arguments | Should -Not -Match '-ComputerName'
        }
        Get-Content -LiteralPath (Join-Path (Join-Path (Join-Path $TestDrive 'dhcp1.corp.example.test') 'state') 'token.dpapi') -Raw | Should -Be 'tnk_one'
        Get-Content -LiteralPath (Join-Path (Join-Path (Join-Path $TestDrive 'dhcp2.corp.example.test') 'state') 'token.dpapi') -Raw | Should -Be 'tnk_two'
    }

    It 'skips exactly the dry run with -SkipDryRun, and otherwise reads through the server''s own configuration' {
        $dryRuns.Clear()
        [void](Install-Server -Server 'dhcp1.corp.example.test' -SkipDryRun)
        $dryRuns.Count | Should -Be 0
        Should -Invoke Register-ScheduledTask -ParameterFilter { $TaskName -eq 'Tenko DHCP mirror dhcp1.corp.example.test' }
        [void](Install-Server -Server 'dhcp1.corp.example.test')
        $dryRuns.Count | Should -Be 1
        $dryRuns[0] | Should -BeLike "*-Once -ConfigPath $(Join-Path (Join-Path $TestDrive 'dhcp1.corp.example.test') 'config.json')"
    }

    It 'installs again in place: the same task, the other server''s token and state untouched' {
        $other = Join-Path (Join-Path (Join-Path $TestDrive 'dhcp2.corp.example.test') 'state') 'token.dpapi'
        $before = (Get-Item -LiteralPath $other).LastWriteTimeUtc
        [void](Install-Server -Server 'dhcp1.corp.example.test' -Token 'tnk_one_new' -SkipDryRun)
        $tasks.Count | Should -Be 2
        Get-Content -LiteralPath (Join-Path (Join-Path (Join-Path $TestDrive 'dhcp1.corp.example.test') 'state') 'token.dpapi') -Raw | Should -Be 'tnk_one_new'
        Get-Content -LiteralPath $other -Raw | Should -Be 'tnk_two'
        (Get-Item -LiteralPath $other).LastWriteTimeUtc | Should -Be $before
    }

    It 'removes one server''s task and directory and keeps the exporter while the other task runs it' {
        Remove-Mirror -InstallDir $installDir -DataDir (Join-Path $TestDrive 'dhcp1.corp.example.test') -TaskName 'Tenko DHCP mirror dhcp1.corp.example.test' -TaskPath '\Tenko\' -Confirm:$false 6>$null
        @($tasks.Keys) | Should -Be @('Tenko DHCP mirror dhcp2.corp.example.test')
        Test-Path -LiteralPath (Join-Path $TestDrive 'dhcp1.corp.example.test') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $installDir 'Tenko-DhcpMirror.ps1') | Should -BeTrue
        Remove-Mirror -InstallDir $installDir -DataDir (Join-Path $TestDrive 'dhcp2.corp.example.test') -TaskName 'Tenko DHCP mirror dhcp2.corp.example.test' -TaskPath '\Tenko\' -Confirm:$false 6>$null
        $tasks.Count | Should -Be 0
        Test-Path -LiteralPath $installDir | Should -BeFalse
    }

    It 'stops with the batch logon remedy when the task never starts, and deletes the plain token' {
        # Without the right no run starts: the scheduler keeps its placeholder time and 0x41303.
        Mock Start-ScheduledTask {}
        $script:TaskInfo = { [pscustomobject]@{ LastRunTime = [datetime]'1999-11-30'; LastTaskResult = [uint32]267011 } }
        $failure = { Install-Server -Server 'dhcp3.corp.example.test' -Token 'tnk_three' -SkipDryRun 3>$null } | Should -Throw -PassThru
        foreach ($part in '\Tenko\Tenko DHCP mirror dhcp3.corp.example.test', 'CORP\gmsa-mirror$', 'never started', 'Log on as a batch job', 'SeBatchLogonRight') {
            $failure.Exception.Message.Contains($part) | Should -BeTrue -Because "the message names $part"
        }
        Test-Path -LiteralPath (Join-Path (Join-Path $TestDrive 'dhcp3.corp.example.test') 'token.pending') | Should -BeFalse
    }

    It 'keeps the message of a run that started and has not ended within the wait' {
        $script:TaskInfo = { [pscustomobject]@{ LastRunTime = (Get-Date).AddMinutes(10); LastTaskResult = [uint32]0x41301 } }
        $failure = { Install-Server -Server 'dhcp4.corp.example.test' -Token 'tnk_four' -SkipDryRun 3>$null } | Should -Throw '*did not store the token*' -PassThru
        $failure.Exception.Message | Should -Not -BeLike '*never started*'
        Test-Path -LiteralPath (Join-Path (Join-Path $TestDrive 'dhcp4.corp.example.test') 'token.pending') | Should -BeFalse
    }
}

Describe 'A remove without -ComputerName' {
    # The levels' owners and access lists are left out here (each has its own test in
    # Boundary.Tests.ps1); the task's forget run is played by emptying state.
    BeforeAll {
        Mock Get-ScheduledTask {}
        Mock Get-MissingLevel { if (-not (Test-Path -LiteralPath $Path)) { $Path } }
        $config = '{"account":"S-1-5-21-1-2-3-1200"}'
    }

    It 'deletes nothing in state itself, and fails naming the state directory when it holds anything' -Skip:($env:OS -ne 'Windows_NT') {
        $data = Join-Path $TestDrive 'planted'
        $state = Join-Path $data 'state'
        [void](New-Item -ItemType Directory -Path $state -Force)
        foreach ($name in 'token.dpapi', 'token.pending', 'state.json', 'mirror-20261211.log') { Set-Content -LiteralPath (Join-Path $state $name) -Value 'x' }
        $target = Join-Path $TestDrive 'elsewhere'
        [void](New-Item -ItemType Directory -Path $target -Force)
        Set-Content -LiteralPath (Join-Path $target 'keep.txt') -Value 'keep'
        Set-Content -LiteralPath (Join-Path $data 'config.json') -Value $config
        [void](New-Item -ItemType Junction -Path (Join-Path $state 'link') -Target $target)
        { Remove-Mirror -InstallDir (Join-Path $TestDrive 'install') -DataDir $data -TaskName 'Tenko DHCP mirror' -TaskPath '\Tenko\' -Confirm:$false 6>$null } |
            Should -Throw "*$state*inspect*"
        Test-Path -LiteralPath (Join-Path $target 'keep.txt') | Should -BeTrue
        @(Get-ChildItem -LiteralPath $state -Force | ForEach-Object { $_.Name } | Sort-Object) | Should -Be @('link', 'mirror-20261211.log', 'state.json', 'token.dpapi', 'token.pending')
    }

    It 'removes the unnamed install''s own files after the forget run and leaves the directories of the servers read over RPC' {
        $mirror = Join-Path $TestDrive 'mirror'
        $data = Join-Path $mirror 'local'
        $other = Join-Path (Join-Path $mirror 'dhcp1.corp.example.test') 'state'
        [void](New-Item -ItemType Directory -Path $other -Force)
        [void](New-Item -ItemType Directory -Path (Join-Path $data 'state') -Force)
        Set-Content -LiteralPath (Join-Path $data 'config.json') -Value $config
        Set-Content -LiteralPath (Join-Path (Join-Path $data 'state') 'token.dpapi') -Value 'local'
        Set-Content -LiteralPath (Join-Path $other 'token.dpapi') -Value 'dhcp1'
        Mock Get-ScheduledTask { if ($TaskName) { [pscustomobject]@{ TaskName = $TaskName; State = 'Ready' } } }
        Mock Start-ScheduledTask {}
        Mock Unregister-ScheduledTask {}
        Mock Wait-TaskResult {
            if (Test-Path -LiteralPath (Join-Path $data 'forget')) { Get-ChildItem -LiteralPath (Join-Path $data 'state') | Remove-Item }
            [uint32]0
        }
        Remove-Mirror -InstallDir (Join-Path $TestDrive 'install') -DataDir $data -TaskName 'Tenko DHCP mirror' -TaskPath '\Tenko\' -Confirm:$false 6>$null
        Should -Invoke Start-ScheduledTask -Times 1 -Exactly
        Test-Path -LiteralPath (Join-Path $data 'config.json') | Should -BeFalse
        Test-Path -LiteralPath $data | Should -BeFalse
        Get-Content -LiteralPath (Join-Path $other 'token.dpapi') -Raw | Should -Match 'dhcp1'
    }

    It 'removes the data directory itself once nothing else is in it' {
        $data = Join-Path $TestDrive 'alone'
        [void](New-Item -ItemType Directory -Path (Join-Path $data 'state') -Force)
        Set-Content -LiteralPath (Join-Path $data 'config.json') -Value $config
        Remove-Mirror -InstallDir (Join-Path $TestDrive 'install') -DataDir $data -TaskName 'Tenko DHCP mirror' -TaskPath '\Tenko\' -Confirm:$false 6>$null
        Test-Path -LiteralPath $data | Should -BeFalse
    }
}

Describe 'What the install takes as its own' {
    It 'refuses a directory that another account owns, or that is a link, at any level' -Skip:($env:OS -ne 'Windows_NT') {
        # The levels above the test folder belong to this user, so the owners are played by
        # Get-Acl: Administrators first, then another account.
        $dir = Join-Path $TestDrive 'foreign'
        [void](New-Item -ItemType Directory -Path $dir -Force)
        Mock Get-Acl { $acl = [System.Security.AccessControl.DirectorySecurity]::new(); $acl.SetOwner([System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')); $acl }
        @(Get-MissingLevel $dir) | Should -BeNullOrEmpty
        @(Get-MissingLevel (Join-Path (Join-Path $TestDrive 'not-there') 'below')) | Should -Be @((Join-Path $TestDrive 'not-there'), (Join-Path (Join-Path $TestDrive 'not-there') 'below'))
        $link = Join-Path $TestDrive 'link'
        [void](New-Item -ItemType Junction -Path $link -Target $dir)
        { Get-MissingLevel (Join-Path $link 'below') } | Should -Throw "*$link is a link*"
        Mock Get-Acl -ParameterFilter { $LiteralPath -eq $dir } { $acl = [System.Security.AccessControl.DirectorySecurity]::new(); $acl.SetOwner([System.Security.Principal.SecurityIdentifier]::new('S-1-5-21-1-2-3-1200')); $acl }
        { Get-MissingLevel $dir } | Should -Throw "*$dir*S-1-5-21-1-2-3-1200*"
    }

    It 'counts a right that writes as a writer, and a right that only reads as none' -Skip:($env:OS -ne 'Windows_NT') {
        $dir = Join-Path $TestDrive 'read'
        [void](New-Item -ItemType Directory -Path $dir -Force)
        $script:Rights = 'ReadAndExecute'
        Mock Get-Acl {
            $acl = [System.Security.AccessControl.DirectorySecurity]::new()
            $acl.SetOwner([System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
            $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new([System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'), $script:Rights, 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
            $acl
        }
        (Get-PathSecurity $dir).Writers | Should -BeNullOrEmpty -Because 'Program Files lets Users read'
        foreach ($rights in 'CreateDirectories', 'CreateFiles', 'DeleteSubdirectoriesAndFiles', 'Delete', 'ChangePermissions', 'TakeOwnership', 'WriteAttributes') {
            $script:Rights = $rights
            (Get-PathSecurity $dir).Writers | Should -Be @('S-1-5-32-545') -Because "$rights changes the folder"
        }
    }

    It 'makes a level with the owner and access list it is given, and never one that exists' -Skip:($env:OS -ne 'Windows_NT') {
        # The installer gives Administrators as the owner, which only an elevated process may
        # set (Boundary.Tests.ps1); here this user stands for them.
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $dir = Join-Path $TestDrive 'owned'
        Initialize-TrustedDirectory -Path $dir -Sddl "O:$($me)D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;$me)(A;OICI;0x1200a9;;;S-1-5-21-1-2-3-1200)"
        $acl = Get-Acl -LiteralPath $dir
        $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value | Should -Be $me
        $acl.AreAccessRulesProtected | Should -BeTrue
        @($acl.Access | Where-Object { $_.IdentityReference.Value -like '*S-1-5-21-1-2-3-1200' }).Count | Should -Be 1
        { Initialize-TrustedDirectory -Path $dir -Sddl "O:$($me)D:P(A;OICI;FA;;;SY)" } | Should -Throw "*$dir*"
    }

    It 'keeps its rule for a trusted level the same as the takeover script''s' {
        $root = Join-Path (Join-Path $PSScriptRoot '..') '..'
        $bodies = foreach ($pair in @(@('mirror', 'Install-TenkoDhcpMirror.ps1', 'Test-TrustedPath'), @('takeover', 'Tenko-Takeover.ps1', 'Test-TkTrustedPath'))) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path (Join-Path (Join-Path $root $pair[0]) $pair[1])).Path, [ref]$null, [ref]$null)
            $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $pair[2] }, $true).Body.Extent.Text -replace '\r', ''
        }
        $bodies[0] | Should -Be $bodies[1]
    }

    It 'reports a failure on the error stream and with exit code 1, so that a caller in another session sees it' {
        $failure = $null
        $badName = 'not a host name'
        & (Join-Path (Join-Path $PSScriptRoot '..') 'Install-TenkoDhcpMirror.ps1') -Remove -ComputerName $badName -ErrorVariable failure 2>$null
        $LASTEXITCODE | Should -Be 1
        # The error variable also holds the errors the script caught; its report comes last.
        "$(@($failure)[-1])" | Should -BeLike 'Install-TenkoDhcpMirror: *'
    }

    It 'never claims that registering the task grants the batch logon right, which it does not' {
        $root = Join-Path (Join-Path $PSScriptRoot '..') '..'
        foreach ($file in (Join-Path (Join-Path $root 'mirror') 'Install-TenkoDhcpMirror.ps1'), (Join-Path (Join-Path $root 'mirror') 'README.md'), (Join-Path (Join-Path $root 'takeover') 'Tenko-Takeover.ps1')) {
            $text = [System.IO.File]::ReadAllText($file) -replace '\s+', ' '
            foreach ($claim in 'batch job when the task is registered', 'grants the right at the registration', 'Registering the task grants it', 'which registering the task grants', 'the task''s registration granted') {
                $text.Contains($claim) | Should -BeFalse -Because "$file must not say '$claim'"
            }
        }
    }

    It 'checks a host name with the same expression as the exporter and the takeover script' {
        $root = Join-Path (Join-Path $PSScriptRoot '..') '..'
        $found = foreach ($file in (Join-Path (Join-Path $root 'mirror') 'Install-TenkoDhcpMirror.ps1'), (Join-Path (Join-Path $root 'mirror') 'Tenko-DhcpMirror.ps1'), (Join-Path (Join-Path $root 'takeover') 'Tenko-Takeover.ps1')) {
            # The expression whose last label must hold a letter, so that no address passes.
            $all = @([regex]::Matches([System.IO.File]::ReadAllText($file), "'\^\(\?=\.\{1,253\}\$\)[^']*\(\?=\[A-Za-z0-9-\]\*\[A-Za-z\]\)[^']*'") | ForEach-Object { $_.Value })
            $all.Count | Should -Be 1 -Because "$file checks a host name with it in one place"
            $all[0]
        }
        @($found | Select-Object -Unique).Count | Should -Be 1
    }
}

Describe 'The takeover script''s contract with this installer' -Skip:($env:OS -ne 'Windows_NT') {
    # The takeover script runs on Windows only; its guard reads this installer's parameter block.
    BeforeAll {
        $installer = Join-Path (Join-Path $PSScriptRoot '..') 'Install-TenkoDhcpMirror.ps1'
        . (Join-Path (Join-Path (Join-Path (Join-Path $PSScriptRoot '..') '..') 'takeover') 'Tenko-Takeover.ps1')
    }

    It 'passes the guard of phase 2, and every parameter the scripted install and removal pass is one of the installer''s' {
        { Assert-TkInstallerContract -Path $installer } | Should -Not -Throw
        $have = @((Get-Command -Name $installer).Parameters.Keys)
        # The splatted table is the one with the URL; the other is the block's answer.
        $install = @($script:TkRemote.InstallExporter.Ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.HashtableAst] }, $true) |
                Where-Object { @($_.KeyValuePairs | ForEach-Object { $_.Item1.Extent.Text }) -contains 'Url' } |
                ForEach-Object { $_.KeyValuePairs | ForEach-Object { $_.Item1.Extent.Text } })
        $remove = @($script:TkRemote.RemoveExporter.Ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] -and $node.CommandElements[0].Extent.Text -eq '$installer' }, $true) |
                ForEach-Object { $_.CommandElements } | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] } | ForEach-Object { $_.ParameterName })
        $passed = $install + 'Credential' + $remove
        $passed | Should -Contain 'ComputerName'
        $passed | Should -Contain 'Remove'
        foreach ($name in $passed) { $have | Should -Contain $name }
    }
}
