# The script's calls to Tenko against the shared fixture fixtures/api-calls.json (issue 54):
# every (method, route, session) the script sends, read from its syntax tree, equals the
# fixture's rows, both ways. A route compares with its placeholders as {} and its query cut
# off; session is 'none' for a call with -NoSession, otherwise 'delegated'. A call whose
# method or path the reading cannot follow fails the test: it is never skipped.

BeforeAll {
    $script:fixture = Join-Path (Join-Path $PSScriptRoot 'fixtures') 'api-calls.json'
    $script:file = Join-Path (Join-Path $PSScriptRoot '..') 'Tenko-Takeover.ps1'

    function Get-TestRoute {
        param([string]$Path)
        return (($Path -replace '\?.*$', '') -replace '\{[^}]*\}', '{}')
    }

    function Get-TestPathText {
        # A string argument's text with each expression in it as {}; $null for anything else.
        param([object]$Ast)
        if ($Ast -is [System.Management.Automation.Language.StringConstantExpressionAst]) { return $Ast.Value }
        if ($Ast -isnot [System.Management.Automation.Language.ExpandableStringExpressionAst]) { return $null }
        $text = $Ast.Extent.Text
        $out = ''
        $at = 1
        foreach ($nested in $Ast.NestedExpressions) {
            $from = $nested.Extent.StartOffset - $Ast.Extent.StartOffset
            $out += $text.Substring($at, $from - $at) + '{}'
            $at = $nested.Extent.EndOffset - $Ast.Extent.StartOffset
        }
        return $out + $text.Substring($at, $text.Length - 1 - $at)
    }

    function Get-TestArgument {
        # The argument of a named parameter, or $null.
        param([System.Management.Automation.Language.CommandAst]$Command, [string]$Name)
        $elements = $Command.CommandElements
        for ($i = 1; $i -lt $elements.Count; $i++) {
            if ($elements[$i] -is [System.Management.Automation.Language.CommandParameterAst] -and $elements[$i].ParameterName -eq $Name) {
                if ($null -ne $elements[$i].Argument) { return $elements[$i].Argument }
                if ($i + 1 -lt $elements.Count) { return $elements[$i + 1] }
            }
        }
        return $null
    }

    function Get-TestForwarded {
        # The enclosing function's parameter that a path passes on whole (a query may follow), or ''.
        param([object]$PathAst, [object]$Function)
        if ($null -eq $Function -or $null -eq $Function.Body.ParamBlock) { return '' }
        $first = $PathAst
        if ($PathAst -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
            if ((Get-TestPathText $PathAst) -notmatch '^\{\}(\?|$)') { return '' }
            $first = $PathAst.NestedExpressions[0]
        }
        if ($first -isnot [System.Management.Automation.Language.VariableExpressionAst]) { return '' }
        $names = @($Function.Body.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        if ($names -contains $first.VariablePath.UserPath) { return $first.VariablePath.UserPath }
        return ''
    }

    function Get-ScriptCall {
        # Calls: 'METHOD route session' per call; Unresolved: the calls the reading cannot follow.
        param([string]$File)
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($File, [ref]$null, [ref]$null)
        $base = @('Invoke-TkHttp', 'Invoke-TkCall', 'Invoke-Tenko')
        $senders = @{ 'Invoke-TkHttp' = @{ Prefix = ''; Param = 'Path' }; 'Invoke-TkCall' = @{ Prefix = '/api/v1'; Param = 'Path'; Session = 'delegated' }; 'Invoke-Tenko' = @{ Prefix = '/api/v1'; Param = 'Path'; Session = 'delegated' } }
        $queue = [System.Collections.Generic.Queue[string]]::new()
        foreach ($name in $base) { $queue.Enqueue($name) }
        $result = @{ Calls = [System.Collections.Generic.List[string]]::new(); Unresolved = [System.Collections.Generic.List[string]]::new() }
        while ($queue.Count -gt 0) {
            $current = $queue.Dequeue()
            $info = $senders[$current]
            foreach ($command in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq $current }, $true)) {
                $function = $command.Parent
                while ($null -ne $function -and $function -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $function = $function.Parent }
                # The three senders pass the path on to each other.
                if ($null -ne $function -and $base -contains $function.Name) { continue }
                $where = "line $($command.Extent.StartLineNumber): $($command.Extent.Text)"
                $method = $info.Method
                if (-not $method) {
                    $argument = Get-TestArgument $command 'Method'
                    if ($argument -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $method = $argument.Value.ToUpperInvariant() }
                }
                $session = $info.Session
                if (-not $session) { $session = $(if (@($command.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -eq 'NoSession' }).Count -gt 0) { 'none' } else { 'delegated' }) }
                $pathAst = Get-TestArgument $command $info.Param
                if (-not $method -or $null -eq $pathAst) { $result.Unresolved.Add($where); continue }
                $forwarded = Get-TestForwarded $pathAst $function
                if ($forwarded) {
                    # A wrapper: its callers' argument is the path.
                    if (-not $senders.ContainsKey($function.Name)) { $queue.Enqueue($function.Name) }
                    $senders[$function.Name] = @{ Prefix = $info.Prefix; Param = $forwarded; Method = $method; Session = $session }
                    continue
                }
                $texts = @()
                if ($pathAst -is [System.Management.Automation.Language.VariableExpressionAst]) {
                    # A local variable: every value assigned to it in the enclosing block.
                    $name = $pathAst.VariablePath.UserPath
                    $block = $command.Parent
                    while ($block -isnot [System.Management.Automation.Language.ScriptBlockAst]) { $block = $block.Parent }
                    $assigned = @($block.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and $n.Left.VariablePath.UserPath -eq $name }, $true))
                    foreach ($assignment in $assigned) {
                        $right = $assignment.Right
                        if ($right -is [System.Management.Automation.Language.PipelineAst] -and $right.PipelineElements.Count -eq 1) { $right = $right.PipelineElements[0] }
                        if ($right -is [System.Management.Automation.Language.CommandExpressionAst]) { $right = $right.Expression }
                        $texts += , (Get-TestPathText $right)
                    }
                } else {
                    $texts = @(, (Get-TestPathText $pathAst))
                }
                if ($texts.Count -eq 0 -or @($texts | Where-Object { $null -eq $_ }).Count -gt 0) { $result.Unresolved.Add($where); continue }
                foreach ($text in $texts) { $result.Calls.Add("$method $(Get-TestRoute ($info.Prefix + $text)) $session") }
            }
        }
        return $result
    }
}

Describe 'The calls to Tenko' {
    BeforeAll {
        $script:sent = Get-ScriptCall $script:file
        $script:listed = @(@((Get-Content -Raw -LiteralPath $script:fixture | ConvertFrom-Json).calls) | ForEach-Object { "$($_.method) $(Get-TestRoute $_.route) $($_.session)" })
    }

    It 'are each read from the script with their method and route' {
        @($script:sent.Unresolved) | Should -BeNullOrEmpty
        $script:sent.Calls.Count | Should -BeGreaterThan 0
    }

    It 'are each in the fixture' {
        @($script:sent.Calls | Select-Object -Unique | Where-Object { $script:listed -notcontains $_ }) | Should -BeNullOrEmpty
    }

    It 'are what each row of the fixture names' {
        @($script:listed | Where-Object { $script:sent.Calls -notcontains $_ }) | Should -BeNullOrEmpty
    }

    It 'fail the reading when a path or method is not written out' {
        $probe = Join-Path $TestDrive 'probe.ps1'
        Set-Content -LiteralPath $probe -Value @(
            'function Get-X { param([string]$Where) Invoke-Tenko -Method GET -Path $Where.Path }'
            'function Get-Y { $route = Get-Route; Invoke-Tenko -Method GET -Path $route }'
            'function Get-Z { param([string]$Verb) Invoke-Tenko -Method $Verb -Path ''/jobs'' }'
            'function Get-W { Invoke-Tenko @splat }'
            'function Get-V { Invoke-Tenko -Method GET -Path ''/jobs'' }'
        )
        $probed = Get-ScriptCall $probe
        $probed.Unresolved.Count | Should -Be 4
        @($probed.Calls) | Should -Be @('GET /api/v1/jobs delegated')
    }
}
