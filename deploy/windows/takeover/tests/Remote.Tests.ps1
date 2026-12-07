# Every block the script runs on a server, in Constrained Language (MIG-17): where App
# Control for Business enforces on a controller, a remote session runs in that mode whatever
# the script's own, so the blocks use cmdlets and core types only. Each block runs in a
# runspace of that mode with every command it calls replaced by a stub that returns one
# object; an error of the language mode fails the test, and nothing else is judged here.

BeforeDiscovery {
    . (Join-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..') -ChildPath 'Tenko-Takeover.ps1')
    $blocks = @($script:TkRemote.Keys | Sort-Object | ForEach-Object { @{ Name = $_ } })
}

BeforeAll {
    . (Join-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..') -ChildPath 'Tenko-Takeover.ps1')
    . (Join-Path $PSScriptRoot 'Fake.ps1')
    # The pipeline cmdlets keep their meaning; everything else a block calls is a stub.
    $keep = 'ForEach-Object', 'Where-Object', 'Select-Object', 'Measure-Object', 'Sort-Object'
    $languageErrors = 'InvalidCastConstructorException|language mode|MethodInvocationNotSupportedInConstrainedLanguage|CannotCreateTypeConstrainedLanguage|ConversionSupportedOnlyToCoreTypes|PropertySetterNotSupportedInConstrainedLanguage|CantInvokeCallOperatorAcrossLanguageBoundaries|NoDotSourcingAcrossLanguages|TypeNotAllowed|NotSupportedInConstrainedLanguage|ConstrainedLanguage'

    function Get-SampleArgument {
        # A value for each parameter of a block, by its declared type.
        param([System.Management.Automation.Language.ScriptBlockAst]$Ast)
        $values = @()
        if ($null -eq $Ast.ParamBlock) { return , $values }
        foreach ($parameter in $Ast.ParamBlock.Parameters) {
            $type = $parameter.StaticType
            $secure = [securestring]::new(); $secure.AppendChar('x')
            $values += , $(switch ($type.Name) {
                    'String' { 'corp.example.test' }
                    'String[]' { , [string[]]@('192.0.2.11') }
                    'Boolean' { $true }
                    'SecureString' { $secure }
                    'PSCredential' { [pscredential]::new('CORP\x', $secure) }
                    'Hashtable' { $script:TkDhcpReadProperties }
                    'Object[]' { , @([pscustomobject]@{ Ip = '192.0.2.101'; Client = '00-00-5e-00-53-11'; Seconds = 60 }) }
                    default { $null }
                })
        }
        return , $values
    }
}

Describe 'The remote blocks' {
    It '<Name> runs in Constrained Language' -ForEach $blocks {
        $block = $script:TkRemote[$Name]
        $ast = $block.Ast
        $commands = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true) |
                ForEach-Object { $_.GetCommandName() } | Where-Object { $_ -and $keep -notcontains $_ } | Select-Object -Unique)
        $state = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault2()
        foreach ($command in $commands) {
            # An access list with an inherited entry whose rights are a hex mask, so the mask's branch runs too.
            $body = $(if ($command -eq 'Get-Acl') { '[pscustomobject]@{ Sddl = "O:BAG:SYD:(A;OICI;0x1200a9;;;BU)" }' } else { '[pscustomobject]@{ Name = "x"; Status = "Stopped"; StartType = "Disabled" }' })
            $state.Commands.Add([System.Management.Automation.Runspaces.SessionStateFunctionEntry]::new($command, $body))
        }
        $state.LanguageMode = [System.Management.Automation.PSLanguageMode]::ConstrainedLanguage
        $runspace = [runspacefactory]::CreateRunspace($state)
        $runspace.Open()
        $shell = [powershell]::Create()
        $shell.Runspace = $runspace
        try {
            $mode = $shell.AddScript('$ExecutionContext.SessionState.LanguageMode').Invoke()
            [string]$mode[0] | Should -Be 'ConstrainedLanguage'
            $shell.Commands.Clear()
            [void]$shell.AddScript($block.ToString())
            foreach ($value in (Get-SampleArgument $ast)) { [void]$shell.AddArgument($value) }
            $failures = @()
            try { [void]$shell.Invoke() } catch { $failures += $_.Exception.InnerException; $failures += $_.Exception }
            $failures += @($shell.Streams.Error | ForEach-Object { $_.Exception; $_.FullyQualifiedErrorId })
            $language = @($failures | Where-Object { $_ } | Where-Object { "$($_.GetType().Name) $_ $(if ($_ -is [System.Management.Automation.IContainsErrorRecord]) { $_.ErrorRecord.FullyQualifiedErrorId })" -match $languageErrors })
            $language | Should -BeNullOrEmpty -Because "a block on a server runs in Constrained Language ($($language -join '; '))"
        } finally {
            $shell.Dispose()
            $runspace.Dispose()
        }
    }

    It 'ReadZones and SetZoneLists list no empty server where Windows names none' {
        # Windows leaves an empty list unset; piped, that unset value was one empty string
        # (lab, 2026-12-03: NotifyServers came back as one ''), and no forwarder was one ''.
        $fakeZone = [pscustomobject]@{ ZoneName = 'corp.example.test'; ZoneType = 'Primary'; IsAutoCreated = $false; IsDsIntegrated = $false; ReplicationScope = 'None'; DynamicUpdate = 'None'; IsReverseLookupZone = $false; SecureSecondaries = 'NoTransfer'; Notify = 'NoNotify'; SecondaryServers = $null; NotifyServers = $null; MasterServers = $null }
        function Get-DnsServerZone { $fakeZone }
        function Get-DnsServerResourceRecord { }
        function Get-DnsServerForwarder { [pscustomobject]@{ IPAddress = $null } }
        function Get-DnsServerScavenging { [pscustomobject]@{ ScavengingState = $false } }
        function Set-DnsServerPrimaryZone { [CmdletBinding(SupportsShouldProcess)] param([string]$Name, [string]$SecureSecondaries, [string]$Notify) [void]$PSCmdlet.ShouldProcess("$Name $SecureSecondaries $Notify") }
        $rows = @(& $script:TkRemote.ReadZones)
        (@($rows[0].Secondaries) + @($rows[0].NotifyServers) + @($rows[0].Masters) + @($rows[1].Masters)).Count | Should -Be 0
        $lists = @(& $script:TkRemote.SetZoneLists 'corp.example.test' @() 'NoTransfer' 'NoNotify' @())[0]
        (@($lists.Secondaries) + @($lists.NotifyServers)).Count | Should -Be 0
    }

    It 'ReadZone answers the update setting when the apex NS read fails, and names that failure' {
        # The thaw needs the setting alone; the way back reads NsError.
        function Get-DnsServerZone { [pscustomobject]@{ ZoneType = 'Primary'; IsDsIntegrated = $true; DynamicUpdate = 'None' } }
        function Get-DnsServerResourceRecord { [CmdletBinding()] param([string]$ZoneName, [string]$Name, [string]$RRType) if ($ZoneName -and $Name -and $RRType) { throw 'the RPC server is unavailable' } }
        $zone = @(& $script:TkRemote.ReadZone 'corp.example.test')[0]
        $zone.Update | Should -Be 'None'
        $zone.NsError | Should -Be 'the RPC server is unavailable'
    }

    It 'ReadZone answers an empty NS set where the zone has none (9714), nothing for a zone the server lacks (9601), and a secondary''s masters from the registry' {
        # The Get cmdlets' ids as the lab measured them: quiet under SilentlyContinue, terminating under Stop.
        # A converted secondary shows its masters in memory while the registry lacks them (lab, 2026-12-07).
        function Get-DnsServerZone { [CmdletBinding()] param([string]$Name) if ($Name -eq 'gone.example.test') { Write-FakeWin32Error -Cmdlet $PSCmdlet -Code 9601 -Message "Failed to get the zone information for $Name." -Quiet } else { [pscustomobject]@{ ZoneType = 'Secondary'; IsDsIntegrated = $false; DynamicUpdate = 'None'; MasterServers = @('192.0.2.53') } } }
        function Get-DnsServerResourceRecord { [CmdletBinding()] param([string]$ZoneName, [string]$Name, [string]$RRType) Write-FakeWin32Error -Cmdlet $PSCmdlet -Code 9714 -Message "Failed to get $Name $RRType record in $ZoneName zone." -Quiet }
        Mock Get-ItemProperty { [pscustomobject]@{ MasterServers = $null } }
        $zone = @(& $script:TkRemote.ReadZone 'corp.example.test')[0]
        @($zone.Ns).Count | Should -Be 0
        $zone.NsError | Should -Be ''
        $zone.Masters | Should -Be 0
        @(& $script:TkRemote.ReadZone 'gone.example.test').Count | Should -Be 0
    }

    It 'no block assigns to a variable of its own parameter''s name, whose type would convert the value (names ignore case)' {
        foreach ($name in $script:TkRemote.Keys) {
            $ast = $script:TkRemote[$name].Ast
            $params = @($(if ($ast.ParamBlock) { $ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath } }))
            $assigned = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left -is [System.Management.Automation.Language.VariableExpressionAst] }, $true) | ForEach-Object { $_.Left.VariablePath.UserPath })
            @($assigned | Where-Object { $params -contains $_ }) | Should -BeNullOrEmpty -Because $name
        }
    }

    It 'the remote blocks call no command that compiles or runs text' {
        foreach ($name in $script:TkRemote.Keys) {
            $text = $script:TkRemote[$name].ToString()
            $text | Should -Not -Match '\b(Invoke-Expression|iex|Add-Type|New-Object|Invoke-Command|Start-Process)\b' -Because $name
            $text | Should -Not -Match '\[scriptblock\]' -Because $name
        }
    }
}
