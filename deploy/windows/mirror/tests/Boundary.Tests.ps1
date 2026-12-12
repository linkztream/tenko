# The privilege boundary of the installer (I = Install-TenkoDhcpMirror.ps1) and of the exporter
# (E = Tenko-DhcpMirror.ps1). First: the elevated installer does no file-system operation
# on a path where any component is a link, is owned by another account than SYSTEM,
# Administrators or TrustedInstaller, or may be written by a non-admin; the one exception is
# removing the directory <DataDir>\state itself, which removes a link without following it.
# Second: the account writes only inside <DataDir>\state, and nothing elevated reads,
# writes, lists or re-ACLs below it once it exists.
#
# Layout: <ProgramFiles>\Tenko and <InstallDir> = <ProgramFiles>\Tenko\mirror with
# O:BA D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA) (row 37); <DataDir> = <InstallDir>\<name>
# with O:BA D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200A9;;;A), holding config.json,
# token.pending and forget; <DataDir>\state with
# O:BA D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200AF;;;A)(A;OICIIO;0x1301BF;;;A), holding
# token.dpapi, state.json and mirror-*.log (A = the account's SID).
#
# Row | Given / action / expected | Test | Runs
#  1 | I's source / parsed / 'state' reaches only the create and the remove calls, no path below
#    | state and no file the account writes is named | 'names no path below state...', 'passes
#    | state only to...' | everywhere
#  2 | E -Once with a state folder / run / the sequence state is not read, no path in state
#    | touched | 'does not read the sequence state...' (mocks observe) | everywhere;
#    | 'leaves a state that is a link to a canary unread' (real junction, a held state.json) | Windows
#  3 | missing levels / install / one CreateDirectory(path, security) per missing level, never on
#    | an existing one; a read-back mismatch refused | 'creates directories only with an access
#    | list' (static: every CreateDirectory call has the list, no other way to make a directory)
#    | everywhere. The behavior per level and the read-back refusal: UNTESTABLE as written; the
#    | call cannot be mocked (a .NET static method, and DirectorySecurity does not exist on
#    | Linux) and the contract names no function to fake. An existing level is covered by row 6.
#  4 | fresh host / install / owners and lists as the layout; no token.pending afterwards |
#    | 'gives each level the owner and access list of the layout...' | Windows, elevated
#  5 | the default %ProgramFiles% / path check / passes | UNTESTABLE-LOCALLY: the check runs
#    | only inside an install, which would write below the real Program Files; the suite has
#    | no CI-only gate for such a test, so none is written.
#  6 | Tenko, mirror or DataDir user-owned or a junction / install / refused, exit 1, nothing
#    | written | 'refuses <level> when it is <kind>...' (six cases) | Windows, elevated
#  7 | DataDir below a parent where Users may create folders / install / refused |
#    | 'refuses a data directory below a parent...' | Windows, elevated
#  8 | a UNC or \\?\ DataDir / install / refused, the path named, nothing created | 'refuses a
#    | \\?\ path', 'refuses a UNC path' | everywhere; the UNC case on Windows elevated only, since
#    | it goes through the administrative share that a non-elevated process cannot write
#  9 | state a junction to a canary / re-install, dry run, -Remove / canary unchanged; only
#    | -Remove removes the link | 're-installs without following...', 'waits for the first run
#    | without following...', 'removes a state that is a link...', 'leaves a link inside
#    | state...' | Windows, elevated; the dry run: row 2's Windows test, not elevated
# 10 | the account / rename or delete state; create and delete a file in it / denied; allowed |
#    | 'lets the account add and delete files in state...' | Windows, elevated. Proved from the
#    | access lists (the rights of the account's SID on state, on DataDir and on a file created
#    | in state); the test machine has no second, unprivileged account to try it with.
# 11 | a pending token / first run / token.dpapi decrypts for the account only; the account
#    | cannot delete token.pending; I deletes it and reports "stored" | I's part: 'hands the
#    | token over in the data directory...' (Windows, elevated, rights from the access list);
#    | E's part: 'seals a pending token from the data directory...' (Windows). "For the account
#    | only": UNTESTABLE locally, it needs a second account to fail the decryption.
# 12 | a pending token and the step 1 refusal / E runs / exit 7; no token.dpapi |
#    | 'ends with 7 when it refuses before storing a pending token' | everywhere
# 13 | result 0x41301 / outcome read / keeps waiting; after the wait a warning, pending file
#    | deleted, exit 1 | 'keeps waiting while the task still runs...' |
#    | Windows, elevated (the contract says Linux, but an install reaches the outcome only
#    | after creating the layout, which needs Administrators as owner; no smaller seam is named)
# 14 | LastRunTime before the start after the wait (the task never started) / install / exit
#    | 1, pending file deleted, the message names the right | 'stops naming the batch logon
#    | right...' | Windows, elevated
# 15 | config.json names another account's SID / re-install / refused, nothing touched |
#    | 'refuses a re-install for another account...' | Windows, elevated (as row 13)
# 16 | DataDir\forget present / E runs / only its own files in state deleted, no token stored,
#    | no push, exit 0 | 'forgets its own files when told to...' | everywhere. A token.pending
#    | in state is not one of them (row 30).
# 17 | -Remove, the forget run succeeds / -Remove / task gone, DataDir gone |
#    | 'removes the task and the data directory after the forget run' | Windows, elevated
# 18 | -Remove, the account disabled / -Remove / config.json, token.pending and forget gone;
#    | state left and named; exit 1 | 'leaves state in place and names it...' | Windows, elevated
# 19-21 | the takeover script | ..\..\takeover\tests\Boundary.Tests.ps1
# 22 | the earlier layout present / new install with a token / old tree untouched; the task
#    | uses the new DataDir | 'leaves the earlier layout alone...' | Windows, elevated. "Named"
#    | no longer holds (row 28).
# 23 | a leftover forget at install; a remove; a remove whose start throws / forget gone before
#    | the token is written and the task starts; the remove stops the task, writes forget,
#    | takes the start time, starts the task; no forget left | 'deletes a leftover forget...',
#    | 'stops the task, writes forget...', 'leaves no forget...' | everywhere (checks faked)
# 24 | every copy of the exporter / install / the file gets O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)
#    | (A;;0x1200a9;;;BU), read back, refused on a mismatch | 'gives the copied exporter its
#    | own access list...' (parsed: a function that sets and reads back the list runs after
#    | each copy) and 'sets the exporter''s list after the copy...' (that function faked, the
#    | copy real) | everywhere; 'gives the exporter read and execute for Users...', 'repairs
#    | the list of an exporter...' | Windows, elevated. The refusal on a mismatch: parsed only.
# 25 | a pending token / E runs / sealed, exit 0, no read, no push | 'ends a hand-over run with
#    | 0...' (sealing faked) | everywhere. The task's result at install / 0 stored; 7, 1, 5, 6
#    | and others fail naming the code | 'reports the token stored on 0', 'fails naming the
#    | task result <Code>' | everywhere (checks faked)
# 26 | a data directory without account in config.json, without config.json or without state /
#    | install, remove / refused before any write, the remedy in order, never "another
#    | account"; the remove unregisters and does not start the task | 'refuses to install
#    | over...', 'unregisters the task and names the remedy...' | everywhere (checks faked).
#    | config.json last: 'keeps config.json while another file of the installer...' | Windows
#    | (a file held open is what makes a delete fail)
# 27 | the remove-by-hand message and the README / parsed / the rmdir remedy, the folder checked
#    | gone, no Remove-Item -Recurse | 'tells how to remove state by hand...' | everywhere
# 28 | the installer / parsed / no path under ProgramData | 'names no path under ProgramData' |
#    | everywhere
# 29 | a privileged account with forget, a pending token and files in state / E runs / refused,
#    | nothing in the data directory created, changed or deleted | 'refuses a privileged
#    | account before...', 'logs no refusal into state' | everywhere
# 30 | the exporter / parsed / no delete of a token.pending in state | 'touches no token.pending
#    | in state' | everywhere; the takeover's part in ..\..\takeover\tests\Boundary.Tests.ps1
# 31 | the exporter's list / the real Set-Acl and read-back on a temp file, the current user as
#    | owner through -Sddl (default: the product's list) / no refusal, the list as given |
#    | 'sets an exporter''s list with the real Set-Acl...' | Windows, not elevated. Also real,
#    | not elevated: Initialize-TrustedDirectory ('makes a level with its list...'), and
#    | Get-MissingLevel with Get-PathSecurity ('passes the system''s own folders...', 'refuses
#    | a level that a user made', 'refuses a level that is a link'). Only elevated: a level of
#    | the product's own lists (owner Administrators) and a whole install or remove.
# 36 | replaced by row 37 (no owner-only list is made); kept: 'reads a full protected list back
#    | as the same...' | Windows, not elevated
# 37 | every level the installer makes / parsed; made / a full protected list, never an owner
#    | alone; no -AlsoOwner, no branch for a list without D: | 'gives every level it makes a
#    | full protected list...' | everywhere; 'makes an intermediate level with exactly the
#    | protected list asked for...' | Windows, not elevated; Tenko and mirror in 'gives each
#    | level the owner and access list...' | Windows, elevated; the intermediate levels' list
#    | as asked for: 'gives the intermediate levels the administrators-only list' (faked) |
#    | everywhere. Only the exporter FILE's list (Users read and execute) is asserted
#    | ('gives the exporter read and execute...', elevated); the task's runs are faked, so
#    | that the task account reaches the file through these levels is not tested (row 41).
# 38 | the token not stored / install; a failed seal / E runs / the message names a privileged
#    | group, batch logon, the profile or key and the log in state, never the DHCP read; E logs
#    | the failure in state with its reason, exit 7, no token in the log; a log that cannot be
#    | written warns and keeps the seal's error | 'names the hand-over run''s causes...',
#    | 'names a privileged task account among the causes...', 'logs a failed seal...', 'keeps
#    | the seal''s error when the log...' | everywhere
# 39 | -Remove / faked scheduler / stop, wait while the task runs, forget, start, unregister
#    | before forget is deleted; a task that never stops fails naming it, no start; a forget
#    | run that never starts warns naming the batch logon right, the task still unregistered |
#    | 'stops the task, writes forget...', 'waits after the stop...', 'fails naming the task
#    | when it does not stop...', 'warns that the forget run never started...' | everywhere
#    | (checks faked)
# 40 | the takeover's walk | ..\..\takeover\tests\Boundary.Tests.ps1, row 20
# 41 | the first run as the task account through administrators-only levels / not a test: proven
#    | by a real install in the lab (bypass traverse checking). No cheap test: it needs a run
#    | under a second, unprivileged account.
# 32 | the exporter's list fails at install / install twice / no data directory after the
#    | first; the second not refused | 'leaves no data directory when...' | everywhere (faked)
# 33 | result 7 at install; the README / install, parsed / a privileged group named beside batch
#    | logon (its DHCP-read part replaced by row 38) | 'names a privileged task account...',
#    | 'names the hand-over run''s causes...' | everywhere
# 34 | a healthy install / its output / one line naming the mirror card and the last result 5 |
#    | 'tells after a healthy install...'; an empty data directory / install / refused as
#    | "empty", not "earlier or unfinished", nothing written | 'refuses an empty data
#    | directory...' | everywhere (faked)
# 35 | the "no state" check / parsed / only a name listing of the data directory compared with
#    | the bare name | 'passes state only to...' | everywhere
#
# Exit codes: the script turns every throw of Install-Mirror and Remove-Mirror into exit 1
# (tested in Install.Tests.ps1), so "exit 1" is asserted here as a throw. The tests call
# Install-Mirror and Remove-Mirror with their parameters and fake only the ScheduledTasks
# cmdlets, the account lookup and the task's own runs; directories, links, owners and access
# lists are real. The elevated tests work in a protected folder they make below the system
# drive's root and remove again, links first, never through a link.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'stubs of the ScheduledTasks cmdlets')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingUsernameAndPasswordParams', '', Justification = 'Register-ScheduledTask takes -User and -Password')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '', Justification = 'Register-ScheduledTask takes -Password as text')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'stubs of the New-ScheduledTask* cmdlets and test helpers')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'the stubs carry the names of the ScheduledTasks cmdlets so the installer can be exercised without the module')]
param()

BeforeDiscovery {
    $windows = $env:OS -eq 'Windows_NT'
    $elevated = $windows -and ([System.Security.Principal.WindowsPrincipal]::new([System.Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($windows -and -not $elevated) { Write-Warning 'Boundary.Tests: this process is not elevated, so the tests marked "elevated" are skipped (the installer sets Administrators as owner).' }
}

BeforeAll {
    $windows = $env:OS -eq 'Windows_NT'
    $mirrorDir = Join-Path $PSScriptRoot '..'
    $installerPath = Join-Path $mirrorDir 'Install-TenkoDhcpMirror.ps1'
    $exporterPath = Join-Path $mirrorDir 'Tenko-DhcpMirror.ps1'
    $accountSid = 'S-1-5-21-1-2-3-1200'
    # Rights by their access-mask bits.
    $right = @{ ReadData = 0x1; AddFile = 0x2; AddSubdirectory = 0x4; DeleteChild = 0x40; Delete = 0x10000; WriteDac = 0x40000; WriteOwner = 0x80000 }

    function New-SecuredDirectory {
        # One directory, made with its owner and access list in the same call.
        param([string]$Path, [string]$Sddl)
        $security = [System.Security.AccessControl.DirectorySecurity]::new()
        $security.SetSecurityDescriptorSddlForm($Sddl)
        if ($PSVersionTable.PSEdition -eq 'Desktop') { [void][System.IO.Directory]::CreateDirectory($Path, $security) }
        else { [void][System.IO.FileSystemAclExtensions]::CreateDirectory($security, $Path) }
        return $Path
    }

    function New-TrustedRoot {
        # A folder below the system drive's root that only SYSTEM and Administrators may write,
        # owned by Administrators: it stands for Program Files, so that the only defect in a
        # test is the one the test plants.
        $path = Join-Path ($env:SystemDrive + '\') ('tenko-boundary-' + [guid]::NewGuid().ToString('N'))
        return (New-SecuredDirectory -Path $path -Sddl 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
    }

    function Test-Link {
        param([string]$Path)
        try { $attributes = [System.IO.File]::GetAttributes($Path) } catch { return $false }
        return (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
    }

    function Test-Present {
        # Exists, as a link or as itself, without following a link.
        param([string]$Path)
        try { [void][System.IO.File]::GetAttributes($Path); return $true } catch { return $false }
    }

    function Remove-TestTree {
        # Removes a link itself and never what it points to.
        param([string]$Path)
        if (-not (Test-Present $Path)) { return }
        if (Test-Link $Path) { [System.IO.Directory]::Delete($Path); return }
        if (-not [System.IO.Directory]::Exists($Path)) { [System.IO.File]::SetAttributes($Path, 'Normal'); [System.IO.File]::Delete($Path); return }
        foreach ($entry in [System.IO.DirectoryInfo]::new($Path).GetFileSystemInfos()) { Remove-TestTree $entry.FullName }
        [System.IO.Directory]::Delete($Path)
    }

    function New-Junction {
        param([string]$Path, [string]$Target)
        [void](New-Item -ItemType Junction -Path $Path -Target $Target)
        if (-not (Test-Link $Path)) { throw "the junction $Path was not made" }
    }

    function New-Canary {
        # A directory with the names the account writes in state and one more: a target that a
        # path through a planted link would reach.
        param([string]$Parent, [string]$Name = 'canary')
        $dir = Join-Path $Parent $Name
        [void](New-Item -ItemType Directory -Path $dir)
        foreach ($file in 'state.json', 'token.pending', 'token.dpapi', 'mirror-20990101.log', 'keep.txt') {
            [System.IO.File]::WriteAllText((Join-Path $dir $file), "canary $file")
        }
        return $dir
    }

    function Get-TreeSnapshot {
        # Every entry below a path, without following links: name, kind, access list, and for a
        # file its size, digest and write time, read from the file itself (a directory listing
        # carries times the file system updates late). Two snapshots are equal when nothing was
        # created, deleted, written or re-ACLed.
        param([string]$Path)
        $rows = [System.Collections.Generic.List[string]]::new()
        $rows.Add(". $((Get-Acl -LiteralPath $Path).Sddl)")
        $todo = [System.Collections.Generic.Stack[string]]::new()
        $todo.Push($Path)
        while ($todo.Count -gt 0) {
            $dir = $todo.Pop()
            foreach ($entry in [System.IO.DirectoryInfo]::new($dir).GetFileSystemInfos()) {
                $relative = $entry.FullName.Substring($Path.Length)
                if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { $rows.Add("$relative link"); continue }
                $sddl = (Get-Acl -LiteralPath $entry.FullName).Sddl
                if ($entry -is [System.IO.DirectoryInfo]) {
                    $rows.Add("$relative dir $sddl")
                    $todo.Push($entry.FullName)
                } else {
                    $hash = (Get-FileHash -LiteralPath $entry.FullName -Algorithm SHA256).Hash
                    $rows.Add("$relative file $sddl $($entry.Length) $hash $([System.IO.File]::GetLastWriteTimeUtc($entry.FullName).Ticks)")
                }
            }
        }
        return ($rows | Sort-Object)
    }

    function Open-Held {
        # Held open with no sharing: any read or write through another handle fails loudly.
        param([string]$Path)
        return [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    }

    function Get-AclShape {
        # Owner, whether the list is protected, and the entries as type;flags;mask;SID, sorted.
        param([string]$Sddl)
        $descriptor = [System.Security.AccessControl.RawSecurityDescriptor]::new($Sddl)
        $entries = @(foreach ($ace in $descriptor.DiscretionaryAcl) { '{0};{1};0x{2:X};{3}' -f $ace.AceQualifier, [int]$ace.AceFlags, $ace.AccessMask, $ace.SecurityIdentifier.Value })
        return [pscustomobject]@{
            Owner = $descriptor.Owner.Value
            Protected = (($descriptor.ControlFlags -band [System.Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -ne 0)
            Entries = @($entries | Sort-Object)
        }
    }

    function Get-GrantedMask {
        # The rights the allow entries for the given SIDs grant on the object itself.
        param([string]$Path, [string[]]$Sids)
        $descriptor = [System.Security.AccessControl.RawSecurityDescriptor]::new((Get-Acl -LiteralPath $Path).Sddl)
        $mask = 0
        foreach ($ace in $descriptor.DiscretionaryAcl) {
            if ($ace.AceQualifier -ne [System.Security.AccessControl.AceQualifier]::AccessAllowed) { continue }
            if (([int]$ace.AceFlags -band [int][System.Security.AccessControl.AceFlags]::InheritOnly) -ne 0) { continue }
            if ($Sids -contains $ace.SecurityIdentifier.Value) { $mask = $mask -bor $ace.AccessMask }
        }
        return $mask
    }

    function Invoke-Captured {
        # Runs an action and keeps its information and warning records and its error.
        param([scriptblock]$Action)
        $records = [System.Collections.Generic.List[string]]::new()
        $failure = $null
        try {
            & $Action 6>&1 3>&1 | ForEach-Object {
                if ($_ -is [System.Management.Automation.InformationRecord]) { $records.Add("info: $($_.MessageData)") }
                elseif ($_ -is [System.Management.Automation.WarningRecord]) { $records.Add("warning: $($_.Message)") }
                else { $records.Add("output: $_") }
            }
        } catch { $failure = $_ }
        return [pscustomobject]@{ Records = $records; Text = ($records -join "`n"); Error = $failure }
    }

    function Get-PlainSnapshot {
        # Every entry below a path with no link in it, on any platform: name, kind, and for a
        # file its size, digest and write time.
        param([string]$Path)
        return @(Get-ChildItem -LiteralPath $Path -Recurse -Force | Sort-Object FullName | ForEach-Object {
                $relative = $_.FullName.Substring($Path.Length)
                if ($_.PSIsContainer) { "$relative dir" }
                else { "$relative file $($_.Length) $((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash) $([System.IO.File]::GetLastWriteTimeUtc($_.FullName).Ticks)" }
            })
    }

    # The exporter's own list after each copy: read and execute for Users, nothing else.
    $exporterSddl = 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)'
}

Describe 'The installer''s source' {
    BeforeAll {
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $installerPath).Path, [ref]$tokens, [ref]$errors)
        $text = $ast.Extent.Text
        $strings = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $node -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true))

        function Find-StateUse {
            # Every use of state in a parsed script that is not a create or remove call, and how
            # many uses there were.
            param([System.Management.Automation.Language.Ast]$Ast)
            $text = $Ast.Extent.Text
            # Functions of the installer that create a directory (with CreateDirectory) or remove
            # one without recursion: the create and remove calls, wrapped.
            $helpers = @($Ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) | Where-Object {
                    $_.Body.Find({ param($node) $node -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $node.Member.Extent.Text -eq 'CreateDirectory' }, $true)
                } | ForEach-Object { $_.Name })
            $tainted = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            # A variable is known by its name within its function; a script variable by its name.
            $nameOf = {
                param($variable)
                $path = $variable.VariablePath.UserPath
                if ($path -match '^(script|global):(.+)$') { return "script:$($Matches[2])" }
                $scope = $variable.Parent
                while ($null -ne $scope -and $scope -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $scope = $scope.Parent }
                return "$(if ($scope) { $scope.Extent.StartOffset } else { 0 }):$($path -replace '^(local|private):', '')"
            }
            $isState = {
                param($node)
                # A task's State read straight from Get-ScheduledTask is not the folder; the same
                # member on anything else (a variable that may hold paths) still counts as the name.
                if ($node -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $node.Parent -is [System.Management.Automation.Language.MemberExpressionAst] -and $node.Parent.Member -eq $node) {
                    $target = $node.Parent.Expression
                    $commands = $(if ($target -is [System.Management.Automation.Language.ParenExpressionAst] -and $target.Pipeline -is [System.Management.Automation.Language.PipelineAst]) { @($target.Pipeline.PipelineElements) } else { @() })
                    if ($commands.Count -eq 1 -and $commands[0] -is [System.Management.Automation.Language.CommandAst] -and $commands[0].GetCommandName() -eq 'Get-ScheduledTask') { return $false }
                }
                # The bare name, also as an anchored pattern ('^state$'), or a path ending in it.
                if ($node -is [System.Management.Automation.Language.StringConstantExpressionAst]) { return ($node.Value -match '(?i)^\^?state\$?$' -or $node.Value -match '(?i)[\\/]state$') }
                if ($node -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) { return ($node.Value -match '(?i)^\S*[\\/]state$') }
                if ($node -is [System.Management.Automation.Language.VariableExpressionAst]) { return $tainted.Contains((& $nameOf $node)) }
                return $false
            }
            # Variables that hold state (or a list holding it), to a fixed point.
            do {
                $before = $tainted.Count
                foreach ($assignment in $Ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true)) {
                    if ($assignment.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and $assignment.Right.Find({ param($node) & $isState $node }, $true)) { [void]$tainted.Add((& $nameOf $assignment.Left)) }
                }
                foreach ($loop in $Ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.ForEachStatementAst] }, $true)) {
                    if ($loop.Condition.Find({ param($node) & $isState $node }, $true)) { [void]$tainted.Add((& $nameOf $loop.Variable)) }
                }
            } while ($tainted.Count -ne $before)
            # The one allowed look at state's existence: a name listing of the data directory
            # (Get-ChildItem -Name into a variable) compared with the bare name. It reads the data
            # directory only, never state; every other use of the name is held to the rule below.
            $listings = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($assignment in $Ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true)) {
                $listing = $assignment.Right.Find({ param($node) $node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Get-ChildItem' -and @($node.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -eq 'Name' }).Count -eq 1 }, $true)
                if ($listing -and $assignment.Left -is [System.Management.Automation.Language.VariableExpressionAst]) { [void]$listings.Add((& $nameOf $assignment.Left)) }
            }
            $compares = 'Icontains', 'Inotcontains', 'Ccontains', 'Cnotcontains', 'Imatch', 'Inotmatch', 'Cmatch', 'Cnotmatch', 'Ieq', 'Ceq', 'Ine', 'Cne'

            $uses = @($Ast.FindAll({ param($node) & $isState $node }, $true) | Where-Object {
                    -not ($_.Parent -is [System.Management.Automation.Language.AssignmentStatementAst] -and $_.Parent.Left -eq $_) -and
                    -not ($_.Parent -is [System.Management.Automation.Language.ForEachStatementAst] -and $_.Parent.Variable -eq $_) -and
                    -not ($_.Parent -is [System.Management.Automation.Language.ParameterAst])
                })
            $found = [System.Collections.Generic.List[string]]::new()
            foreach ($use in $uses) {
                $where = "$($use.Extent.Text) (line $($use.Extent.StartLineNumber))"
                if ($use -is [System.Management.Automation.Language.VariableExpressionAst] -and $use.Parent -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
                    # A message names it; a path below it was refused by the test above.
                    $next = $(if ($use.Extent.EndOffset -lt $text.Length) { $text[$use.Extent.EndOffset] } else { '' })
                    if ($next -eq '\' -or $next -eq '/') { $found.Add("a path below state: $where") }
                    continue
                }
                $child = $use
                $node = $use.Parent
                $verdict = $null
                while ($null -eq $verdict) {
                    if ($null -eq $node) { $verdict = "state is used outside a create or remove call: $where"; break }
                    if ($node -is [System.Management.Automation.Language.AssignmentStatementAst] -or ($node -is [System.Management.Automation.Language.ForEachStatementAst] -and $node.Condition -eq $child)) { $verdict = 'ok'; break }
                    if ($node -is [System.Management.Automation.Language.BinaryExpressionAst] -and $use -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $node.Right -eq $use -and
                        $compares -contains [string]$node.Operator -and $node.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and $listings.Contains((& $nameOf $node.Left))) { $verdict = 'ok'; break }
                    if ($node -is [System.Management.Automation.Language.CommandAst]) {
                        $name = $node.GetCommandName()
                        if ($name -eq 'Join-Path') {
                            $index = $node.CommandElements.IndexOf($child)
                            $named = $(if ($index -gt 0 -and $node.CommandElements[$index - 1] -is [System.Management.Automation.Language.CommandParameterAst]) { $node.CommandElements[$index - 1].ParameterName } else { '' })
                            $positional = @($node.CommandElements | Select-Object -Skip 1 | Select-Object -First ([math]::Max($index - 1, 0)) | Where-Object { $_ -isnot [System.Management.Automation.Language.CommandParameterAst] }).Count
                            if ($named -eq 'Path' -or ($named -eq '' -and $positional -eq 0)) { $verdict = "a path below state: $where"; break }
                            $child = $node; $node = $node.Parent; continue
                        }
                        if ($helpers -contains $name) { $verdict = 'ok'; break }
                        $verdict = "state is passed to $name`: $where"; break
                    }
                    if ($node -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) {
                        $member = $node.Member.Extent.Text
                        $type = $node.Expression.Extent.Text -replace '\s', ''
                        if ($member -eq 'CreateDirectory') { $verdict = 'ok'; break }
                        if ($member -eq 'Delete' -and $type -match '^\[(System\.)?IO\.Directory\]$' -and @($node.Arguments).Count -eq 1) { $verdict = 'ok'; break }
                        if ($member -eq 'Combine' -and $type -match '^\[(System\.)?IO\.Path\]$' -and $node.Arguments[-1] -eq $child) { $child = $node; $node = $node.Parent; continue }
                        $verdict = "state is passed to $type::$member`: $where"; break
                    }
                    $child = $node
                    $node = $node.Parent
                }
                if ($verdict -ne 'ok') { $found.Add($verdict) }
            }
            return [pscustomobject]@{ Uses = $uses.Count; Found = @($found) }
        }
    }

    It 'names no path below state and no file the account writes there' {
        $found = @(foreach ($string in $strings) {
                if ($string.Value -match '(?i)(^|[\\/])state[\\/]') { "a path below state: $($string.Extent.Text) (line $($string.Extent.StartLineNumber))" }
                if ($string.Value -match '(?i)token\\?\.dpapi|state\\?\.json|mirror-(\*|\\d|\d)') { "a file the account writes: $($string.Extent.Text) (line $($string.Extent.StartLineNumber))" }
            })
        $found | Should -BeNullOrEmpty
    }

    It 'passes state only to the calls that create it and remove it, never to a call that reads, lists or changes it' {
        $result = Find-StateUse $ast
        $result.Uses | Should -BeGreaterThan 0 -Because 'the installer creates and removes state'
        $result.Found | Should -BeNullOrEmpty
    }

    It 'still finds State on an object that may hold a path, and lets a task''s State from Get-ScheduledTask pass' {
        $flagged = [System.Management.Automation.Language.Parser]::ParseInput('function Test-One { param($Layout) Get-ChildItem -LiteralPath $Layout.State }', [ref]$null, [ref]$null)
        (Find-StateUse $flagged).Found | Should -Not -BeNullOrEmpty -Because 'a State member passed to a file cmdlet is a use of state'
        $passed = [System.Management.Automation.Language.Parser]::ParseInput('function Test-Two { param($Name) while ((Get-ScheduledTask -TaskName $Name).State -eq ''Running'') { Start-Sleep -Seconds 1 } }', [ref]$null, [ref]$null)
        (Find-StateUse $passed).Found | Should -BeNullOrEmpty
    }

    It 'creates directories only with an access list, one CreateDirectory call with its security, never another way' {
        $creates = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $node.Member.Extent.Text -eq 'CreateDirectory' }, $true))
        $creates.Count | Should -BeGreaterThan 0 -Because 'each missing level is made with CreateDirectory(path, security)'
        foreach ($create in $creates) { @($create.Arguments).Count | Should -Be 2 -Because "$($create.Extent.Text) must carry the access list" }
        $other = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true) | Where-Object {
                $name = $_.GetCommandName()
                ($name -in 'mkdir', 'md') -or ($name -eq 'New-Item' -and $_.Extent.Text -match '(?i)Directory')
            } | ForEach-Object { "$($_.Extent.Text) (line $($_.Extent.StartLineNumber))" })
        $other | Should -BeNullOrEmpty
    }

    It 'gives the copied exporter its own access list after every copy, and reads it back' {
        $text.ToLowerInvariant().Contains($exporterSddl.ToLowerInvariant()) | Should -BeTrue -Because 'the installer names the exporter''s list'
        $functions = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true))
        $setters = @($functions | Where-Object { $_.Name -notin 'Install-Mirror', 'Remove-Mirror' -and $_.Body.Extent.Text -match '(?i)\bSet-Acl\b|SetAccessControl' })
        $setters | Should -Not -BeNullOrEmpty -Because 'a function sets the list, so that each copy can call it'
        foreach ($setter in $setters) {
            $setter.Body.Extent.Text | Should -Match '(?i)\bGet-Acl\b|GetAccessControl' -Because "$($setter.Name) reads the list back"
            $setter.Body.Extent.Text | Should -Match '(?i)\bthrow\b' -Because "$($setter.Name) refuses a list that did not take"
        }
        $after = '(?i)\b(Set-Acl|SetAccessControl|' + (($setters | ForEach-Object { [regex]::Escape($_.Name) }) -join '|') + ')\b'
        $copies = @($ast.FindAll({ param($node)
                    ($node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -in 'Copy-Item', 'copy', 'cp') -or
                    ($node -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $node.Member.Extent.Text -in 'Copy', 'CopyTo')
                }, $true))
        $copies | Should -Not -BeNullOrEmpty
        foreach ($copy in $copies) {
            $function = $copy.Parent
            while ($function -and $function -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $function = $function.Parent }
            $rest = $function.Extent.Text.Substring($copy.Extent.EndOffset - $function.Extent.StartOffset)
            $rest | Should -Match $after -Because "the copy on line $($copy.Extent.StartLineNumber) is followed by the list"
        }
    }

    It 'tells how to remove state by hand with rmdir and a check that the folder is gone, never Remove-Item -Recurse' {
        $byHand = @($strings | Where-Object { $_.Value -match '(?i)by hand' })
        $byHand | Should -Not -BeNullOrEmpty
        foreach ($string in $byHand) {
            $string.Value | Should -Match 'cmd /c rmdir /s /q' -Because "line $($string.Extent.StartLineNumber) names the remedy"
            $string.Value | Should -Match '(?i)\bgone\b' -Because "line $($string.Extent.StartLineNumber) says to check that the folder is gone"
        }
        $recursive = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -in 'Remove-Item', 'rm', 'del', 'rd', 'rmdir' -and $node.Extent.Text -match '(?i)\s-r' }, $true))
        $recursive | Should -BeNullOrEmpty
        $readme = [System.IO.File]::ReadAllText((Join-Path $mirrorDir 'README.md'))
        @($readme -split "`n" | Where-Object { $_ -match 'Remove-Item -Recurse' -and $_ -notmatch '(?i)\bnever\b' }) | Should -BeNullOrEmpty -Because 'the README names it only as a never'
        $readme | Should -Match '(?s)cmd /c rmdir /s /q.{0,400}\bgone\b' -Because 'the README says to check that the folder is gone'
    }

    It 'names no path under ProgramData' {
        $found = @($ast.FindAll({ param($node)
                    (($node -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $node -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) -and $node.Value -match '(?i)ProgramData') -or
                    ($node -is [System.Management.Automation.Language.VariableExpressionAst] -and $node.VariablePath.UserPath -match '(?i)^env:(ProgramData|ALLUSERSPROFILE)$')
                }, $true) | ForEach-Object { "$($_.Extent.Text) (line $($_.Extent.StartLineNumber))" })
        $found | Should -BeNullOrEmpty
    }

    It 'names the hand-over run''s causes where the token was not stored, and the log in state, but no DHCP read' {
        $failed = @($strings | Where-Object { $_.Value -match '(?i)did not store the token' })
        $failed | Should -Not -BeNullOrEmpty
        foreach ($string in $failed) {
            $string.Value | Should -Match '(?i)privileged group' -Because "line $($string.Extent.StartLineNumber) names the cause"
            $string.Value | Should -Match '(?i)batch'
            $string.Value | Should -Match '(?i)profile|key' -Because 'DPAPI needs the account''s profile and key'
            $string.Value | Should -Match '(?i)\blog\b.*\bstate\b|\bstate\b.*\blog\b' -Because 'the exporter logs a failed seal there'
            $string.Value | Should -Not -Match '(?i)DHCP' -Because 'the hand-over run never reads the DHCP server'
        }
        # The README's paragraph that says what 7 means at install.
        $readme = [System.IO.File]::ReadAllText((Join-Path $mirrorDir 'README.md')) -replace "`r", ''
        $paragraph = @($readme -split "`n`n" | Where-Object { $_ -match '7 means' })
        $paragraph | Should -Not -BeNullOrEmpty
        $paragraph -join "`n" | Should -Match '(?i)privileged group'
        $paragraph -join "`n" | Should -Match '(?i)batch'
        $paragraph -join "`n" | Should -Match '(?i)profile|key'
        $paragraph -join "`n" | Should -Match '(?i)\blog\b.*\bstate\b|\bstate\b.*\blog\b' -Because 'the README points to the log in state'
        $paragraph -join "`n" | Should -Not -Match '(?i)DHCP' -Because 'the hand-over run never reads the DHCP server'
    }

    It 'gives every level it makes a full protected list, never an owner alone' {
        # Every list the installer names starts with its owner and holds a D: section.
        @($strings | Where-Object { $_.Value -match '^O:' -and $_.Value -notmatch 'D:' } | ForEach-Object { "$($_.Extent.Text) (line $($_.Extent.StartLineNumber))" }) | Should -BeNullOrEmpty
        $functions = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true))
        $initialize = $functions | Where-Object { $_.Name -eq 'Initialize-TrustedDirectory' }
        @($initialize.Body.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath }) | Should -Not -Contain 'AlsoOwner'
        foreach ($function in $functions | Where-Object { $_.Name -in 'Initialize-TrustedDirectory', 'Test-SameSecurity' }) {
            $branch = @($function.Body.FindAll({ param($node) $node -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $node.Value -match '^D:?$' }, $true))
            $branch | Should -BeNullOrEmpty -Because "$($function.Name) has no branch for a list without D:"
        }
    }
}

Describe 'The exporter''s source' {
    It 'touches no token.pending in state' {
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $exporterPath).Path, [ref]$tokens, [ref]$errors)
        # Every path to a token.pending starts from the configuration's folder, the data directory.
        $joins = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Join-Path' -and $node.Extent.Text -match 'token\.pending' }, $true))
        @($joins | Where-Object { $_.Extent.Text -notmatch 'ConfigPath' } | ForEach-Object { "$($_.Extent.Text) (line $($_.Extent.StartLineNumber))" }) | Should -BeNullOrEmpty
        # A pattern that picks token.pending out of a listing (of state) deletes it there.
        @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $node.Value -match 'token\\\.pending' }, $true) |
                ForEach-Object { "$($_.Extent.Text) (line $($_.Extent.StartLineNumber))" }) | Should -BeNullOrEmpty
    }
}

Describe 'A path the installer refuses before it writes anything' {
    BeforeAll {
        . $installerPath
        function Get-ScheduledTask { [CmdletBinding()] param($TaskName, $TaskPath) }
        function Register-ScheduledTask { param($TaskName, $TaskPath, $Action, $Trigger, $Settings, $Principal, $User, $Password, $RunLevel) }
        function New-ScheduledTaskAction { param($Execute, $Argument) return [pscustomobject]@{ Execute = $Execute; Argument = $Argument } }
        function New-ScheduledTaskTrigger { param([switch]$Once, $At, $RepetitionInterval) return [pscustomobject]@{ At = $At } }
        function New-ScheduledTaskSettingsSet { param($MultipleInstances, $ExecutionTimeLimit, [switch]$StartWhenAvailable, [switch]$AllowStartIfOnBatteries, [switch]$DontStopIfGoingOnBatteries, [switch]$DontStopOnIdleEnd, $Compatibility) return [pscustomobject]@{} }
        function New-ScheduledTaskPrincipal { param($UserId, $LogonType, $RunLevel) return [pscustomobject]@{ UserId = $UserId } }
        function Start-ScheduledTask { param($TaskName, $TaskPath) }
        function Get-ScheduledTaskInfo { param($TaskName, $TaskPath) }
        Mock Resolve-AccountSid { if ($env:OS -eq 'Windows_NT') { [System.Security.Principal.SecurityIdentifier]::new($accountSid) } }
        Mock Register-ScheduledTask { throw 'the task was registered' }

        function Assert-Refused {
            # Both directories below the given base, which the install must refuse by its form.
            param([string]$Base)
            $installDir = $Base + '\mirror'
            $result = Invoke-Captured {
                Install-Mirror -Url 'https://tenko1.corp.example.test:8443' -MirrorId 'm1' -Fingerprint ('ab' * 32) -Account 'CORP\gmsa-mirror$' `
                    -PowerShell 'powershell.exe' -InstallDir $installDir -DataDir ($installDir + '\local') -TaskName 'Tenko DHCP mirror' -TaskPath '\Tenko\' `
                    -SourceDir $mirrorDir -SkipDryRun
            }
            $result.Error | Should -Not -BeNullOrEmpty
            $result.Error.Exception.Message | Should -BeLike "*$installDir*" -Because 'the refusal names the path it refuses'
            Test-Path -LiteralPath (Join-Path $TestDrive 'long') | Should -BeFalse -Because 'nothing is created before the paths are checked'
            Should -Invoke Register-ScheduledTask -Times 0 -Exactly -Scope It
        }
    }

    AfterEach {
        # An install that did not refuse may have left a folder whose list leaves this user out;
        # as its owner this user may grant itself access again, then remove it.
        $long = Join-Path $TestDrive 'long'
        if ($windows -and (Test-Present $long)) {
            $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            $null = icacls.exe $long /grant "*$($me):(OI)(CI)F" /T /C /Q
            Remove-TestTree $long
        }
    }

    It 'refuses a \\?\ path' {
        Assert-Refused -Base ('\\?\' + (Join-Path $TestDrive 'long'))
    }

    # On Windows the share is this host's administrative share of the test folder, which an
    # elevated process could write through; elsewhere a name that never resolves.
    It 'refuses a UNC path' -Skip:($windows -and -not $elevated) {
        $local = Join-Path $TestDrive 'long'
        $base = $(if ($windows) { '\\localhost\' + $local.Substring(0, 1) + '$' + $local.Substring(2) } else { '\\server.example.test\share\long' })
        Assert-Refused -Base $base
    }
}

Describe 'The installer with its file-system checks faked' {
    BeforeAll {
        . $installerPath
        $script:WaitSeconds = 2
        function New-ScheduledTaskAction { param($Execute, $Argument) return [pscustomobject]@{ Execute = $Execute; Argument = $Argument } }
        function New-ScheduledTaskTrigger { param([switch]$Once, $At, $RepetitionInterval) return [pscustomobject]@{ At = $At } }
        function New-ScheduledTaskSettingsSet { param($MultipleInstances, $ExecutionTimeLimit, [switch]$StartWhenAvailable, [switch]$AllowStartIfOnBatteries, [switch]$DontStopIfGoingOnBatteries, [switch]$DontStopOnIdleEnd, $Compatibility) return [pscustomobject]@{} }
        function New-ScheduledTaskPrincipal { param($UserId, $LogonType, $RunLevel) return [pscustomobject]@{ UserId = $UserId } }
        function Get-ScheduledTask { [CmdletBinding()] param($TaskName, $TaskPath) }
        function Unregister-ScheduledTask { [CmdletBinding(SupportsShouldProcess)] param($TaskName, $TaskPath) $null = $PSCmdlet.ShouldProcess($TaskName) }
        function Register-ScheduledTask { param($TaskName, $TaskPath, $Action, $Trigger, $Settings, $Principal, $User, $Password, $RunLevel) }
        function Start-ScheduledTask { param($TaskName, $TaskPath) }
        function Stop-ScheduledTask { [CmdletBinding()] param($TaskName, $TaskPath) }
        function Get-ScheduledTaskInfo { param($TaskName, $TaskPath) }

        # The levels exist and pass the path check; the account is the test SID. Everything else
        # is real files below the test drive.
        Mock Get-MissingLevel { @() }
        Mock Initialize-TrustedDirectory { throw "the install made $Path" }
        Mock Resolve-AccountSid { $accountSid }
        Mock Get-ScheduledTask {
            if ($TaskName) { if ($script:Tasks.ContainsKey($TaskName)) { $script:Tasks[$TaskName] } }
            else { @($script:Tasks.Values) }
        }
        Mock Register-ScheduledTask {
            $script:Tasks[$TaskName] = [pscustomobject]@{ TaskName = $TaskName; TaskPath = $TaskPath; State = 'Ready'; Actions = @([pscustomobject]@{ Arguments = $Action.Argument }) }
            $script:Tasks[$TaskName]
        }
        Mock Unregister-ScheduledTask {
            $script:Events.Add('unregister forget=' + ($null -ne $script:Faked -and (Test-Path -LiteralPath (Join-Path $script:Faked.DataDir 'forget'))))
            [void]$script:Tasks.Remove($TaskName)
        }
        Mock Start-ScheduledTask { $script:Events.Add('start forget=' + (Test-Path -LiteralPath (Join-Path $script:Faked.DataDir 'forget'))); if ($script:OnTaskStart) { & $script:OnTaskStart } }
        Mock Stop-ScheduledTask { $script:Events.Add('stop') }
        Mock Get-ScheduledTaskInfo { [pscustomobject]@{ LastRunTime = (Get-Date).AddMinutes(10); LastTaskResult = [uint32]$script:TaskResult } }
        Mock Get-RunStart {
            $script:Events.Add('since forget=' + (Test-Path -LiteralPath (Join-Path $script:Faked.DataDir 'forget')))
            $now = Get-Date
            $now.AddTicks(-($now.Ticks % [timespan]::TicksPerSecond))
        }
        # The function that sets the exporter's list (found by its Set-Acl or SetAccessControl):
        # faked, since an owner of Administrators needs elevation; it notes the file it found.
        $parsed = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $installerPath).Path, [ref]$null, [ref]$null)
        $setters = @($parsed.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) |
                Where-Object { $_.Name -notin 'Install-Mirror', 'Remove-Mirror' -and $_.Body.Extent.Text -match '(?i)\bSet-Acl\b|SetAccessControl' } | ForEach-Object { $_.Name })
        foreach ($setter in $setters) {
            Mock $setter {
                $target = Join-Path $script:Faked.InstallDir 'Tenko-DhcpMirror.ps1'
                $script:Events.Add('list ' + $(if (Test-Path -LiteralPath $target) { (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash } else { 'none' }))
            }
        }

        $taskName = 'Tenko DHCP mirror boundary test'
        $currentConfig = "{`"url`":`"https://tenko1.corp.example.test:8443`",`"mirror`":`"m1`",`"fingerprint`":`"AB`",`"account`":`"$accountSid`"}"

        function New-FakedLayout {
            # current: as this installer leaves it; the others: an earlier or unfinished layout.
            param([string]$Shape = 'current')
            $installDir = Join-Path (Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))) 'mirror'
            $dataDir = Join-Path $installDir 'local'
            [void](New-Item -ItemType Directory -Path $dataDir -Force)
            if ($Shape -notin 'no-state', 'empty') { [void](New-Item -ItemType Directory -Path (Join-Path $dataDir 'state')) }
            $config = Join-Path $dataDir 'config.json'
            switch ($Shape) {
                'no-account' { Set-Content -LiteralPath $config -Value '{"url":"https://tenko1.corp.example.test:8443","mirror":"m1","fingerprint":"AB"}' -Encoding ASCII }
                'no-config' {}
                'empty' {}
                default { Set-Content -LiteralPath $config -Value $currentConfig -Encoding ASCII }
            }
            $script:Faked = @{ InstallDir = $installDir; DataDir = $dataDir; State = (Join-Path $dataDir 'state'); Config = $config }
            return $script:Faked
        }

        function Invoke-FakedInstall {
            param([hashtable]$Layout, [switch]$NoToken)
            $install = @{
                Url = 'https://tenko1.corp.example.test:8443'; MirrorId = 'm1'; Fingerprint = ('ab' * 32); Account = 'CORP\gmsa-mirror$'
                PowerShell = 'powershell.exe'; InstallDir = $Layout.InstallDir; DataDir = $Layout.DataDir; TaskName = $taskName; TaskPath = '\Tenko\'
                SourceDir = $mirrorDir; SkipDryRun = $true
            }
            if (-not $NoToken) { $install.Token = ConvertTo-SecureString -String 'tnk-boundary-token' -AsPlainText -Force }
            return (Invoke-Captured { Install-Mirror @install })
        }

        function Invoke-FakedRemove {
            param([hashtable]$Layout)
            return (Invoke-Captured { Remove-Mirror -InstallDir $Layout.InstallDir -DataDir $Layout.DataDir -TaskName $taskName -TaskPath '\Tenko\' -Confirm:$false })
        }

        function Add-FakedTask {
            $task = [pscustomobject]@{ TaskName = $taskName; TaskPath = '\Tenko\'; Actions = @([pscustomobject]@{ Arguments = "-File `"$(Join-Path $script:Faked.InstallDir 'Tenko-DhcpMirror.ps1')`"" }) }
            # The task's state as Task Scheduler reports it: Running while $script:RunningPolls
            # lasts, one read at a time, each read noted.
            $task | Add-Member -MemberType ScriptProperty -Name State -Value {
                $state = $(if ($script:RunningPolls -gt 0) { $script:RunningPolls--; 'Running' } else { 'Ready' })
                $script:Events.Add("poll $state forget=" + (Test-Path -LiteralPath (Join-Path $script:Faked.DataDir 'forget')))
                $state
            }
            $script:Tasks[$taskName] = $task
        }

        # The remedy for an earlier or unfinished layout, in its order.
        function Get-RemedyPattern {
            param([string]$DataDir)
            return '(?is)unregister.*process.*cmd /c rmdir /s /q "' + [regex]::Escape($DataDir) + '".*\bgone\b.*\bagain\b'
        }
    }

    BeforeEach {
        $script:Tasks = @{}
        $script:Events = [System.Collections.Generic.List[string]]::new()
        $script:OnTaskStart = $null
        $script:TaskResult = 0
        $script:RunningPolls = 0
    }

    Context 'The forget marker' {
        It 'deletes a leftover forget before it hands the token over and starts the task' {
            $layout = New-FakedLayout
            [System.IO.File]::WriteAllText((Join-Path $layout.DataDir 'forget'), '')
            Mock Write-PendingToken {
                $script:Events.Add('token forget=' + (Test-Path -LiteralPath (Join-Path $Dir 'forget')))
                $path = Join-Path $Dir 'token.pending'
                [System.IO.File]::WriteAllText($path, 'tnk-boundary-token')
                $path
            }
            $result = Invoke-FakedInstall -Layout $layout
            $result.Error | Should -BeNullOrEmpty
            @($script:Events | Where-Object { $_ -match '^(token|start) ' }) | Should -Be @('token forget=False', 'start forget=False')
            Test-Path -LiteralPath (Join-Path $layout.DataDir 'forget') | Should -BeFalse
        }

        It 'leaves no forget when the start of the forget run fails' {
            $layout = New-FakedLayout
            Add-FakedTask
            $script:OnTaskStart = { throw 'the task could not be started' }
            $result = Invoke-FakedRemove -Layout $layout
            $result.Error | Should -Not -BeNullOrEmpty
            Test-Path -LiteralPath (Join-Path $layout.DataDir 'forget') | Should -BeFalse
        }

        It 'stops the task, writes forget, waits until it no longer runs, starts it and unregisters it while forget is still there' {
            $layout = New-FakedLayout
            Add-FakedTask
            $script:RunningPolls = 1
            $result = Invoke-FakedRemove -Layout $layout
            $result.Error | Should -BeNullOrEmpty
            # Every run that can start once forget is written, by the trigger or the remove, is a
            # forget run; the start time is taken just before the start.
            @($script:Events | Where-Object { $_ -match '^(stop|poll|since|start|unregister)' }) | Select-Object -First 6 |
                Should -Be @('stop', 'poll Running forget=True', 'poll Ready forget=True', 'since forget=True', 'start forget=True', 'unregister forget=True')
            Test-Path -LiteralPath (Join-Path $layout.DataDir 'forget') | Should -BeFalse
        }

        It 'waits after the stop until the task no longer runs, then starts the forget run' {
            $layout = New-FakedLayout
            Add-FakedTask
            $script:RunningPolls = 2
            $result = Invoke-FakedRemove -Layout $layout
            $result.Error | Should -BeNullOrEmpty
            $events = @($script:Events)
            $stop = [array]::IndexOf($events, 'stop')
            $start = [array]::IndexOf($events, 'start forget=True')
            $stop | Should -BeGreaterOrEqual 0
            $start | Should -BeGreaterThan $stop
            @($events[$stop..$start] | Where-Object { $_ -like 'poll Running *' }).Count | Should -Be 2 -Because 'both reads of a running task came between the stop and the start'
            @($events[$stop..$start] | Where-Object { $_ -like 'poll *' })[-1] | Should -BeLike 'poll Ready *' -Because 'the start follows a read of a task that no longer runs'
        }

        It 'fails naming the task when it does not stop, without starting a forget run' {
            $layout = New-FakedLayout
            Add-FakedTask
            $script:RunningPolls = [int]::MaxValue
            $result = Invoke-FakedRemove -Layout $layout
            $result.Error | Should -Not -BeNullOrEmpty
            $result.Error.Exception.Message | Should -BeLike "*$taskName*"
            Should -Invoke Start-ScheduledTask -Times 0 -Exactly
            Should -Invoke Unregister-ScheduledTask -Times 0 -Exactly
            Test-Path -LiteralPath (Join-Path $layout.DataDir 'forget') | Should -BeFalse
        }

        It 'warns that the forget run never started, naming the batch logon right, and still unregisters the task' {
            $layout = New-FakedLayout
            Add-FakedTask
            Mock Get-ScheduledTaskInfo { [pscustomobject]@{ LastRunTime = [datetime]'1999-11-30'; LastTaskResult = [uint32]267011 } }
            $result = Invoke-FakedRemove -Layout $layout
            $result.Error | Should -BeNullOrEmpty
            @($result.Records | Where-Object { $_ -like 'warning: *never started*SeBatchLogonRight*' }).Count | Should -Be 1
            Should -Invoke Unregister-ScheduledTask -Times 1 -Exactly
        }
    }

    Context 'The exporter''s access list' {
        It 'sets the exporter''s list after the copy, also over an exporter already there' {
            $layout = New-FakedLayout
            $target = Join-Path $layout.InstallDir 'Tenko-DhcpMirror.ps1'
            [System.IO.File]::WriteAllText($target, '# an earlier exporter')
            $result = Invoke-FakedInstall -Layout $layout
            $result.Error | Should -BeNullOrEmpty
            $copied = (Get-FileHash -LiteralPath $exporterPath -Algorithm SHA256).Hash
            (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash | Should -Be $copied
            @($script:Events | Where-Object { $_ -like 'list *' }) | Should -Contain "list $copied" -Because 'the list is set on the copied file'
        }
    }

    Context 'The first run''s result' {
        It 'reports the token stored on 0' {
            $result = Invoke-FakedInstall -Layout (New-FakedLayout)
            $result.Error | Should -BeNullOrEmpty
            $result.Text | Should -Match '(?i)stored'
        }

        # 2147943731 = 0x80070533, the result when the account is disabled.
        It 'fails naming the task result <Code>' -ForEach @(
            @{ Code = 7 }, @{ Code = 1 }, @{ Code = 5 }, @{ Code = 6 }, @{ Code = 2147943731 }
        ) {
            $script:TaskResult = $Code
            $layout = New-FakedLayout
            $result = Invoke-FakedInstall -Layout $layout
            $result.Error | Should -Not -BeNullOrEmpty -Because "result $Code does not mean stored"
            $result.Error.Exception.Message | Should -Match ('(?i)(0x0*{0:X}|\b{1})\b' -f [uint32]$Code, [uint32]$Code)
            Test-Path -LiteralPath (Join-Path $layout.DataDir 'token.pending') | Should -BeFalse
        }
    }

    Context 'An earlier or unfinished layout' {
        It 'refuses to install over a data directory <Case>, before it writes anything' -ForEach @(
            @{ Case = 'whose config.json names no account'; Shape = 'no-account' }
            @{ Case = 'without config.json'; Shape = 'no-config' }
            @{ Case = 'without state'; Shape = 'no-state' }
        ) {
            $layout = New-FakedLayout -Shape $Shape
            $before = Get-PlainSnapshot $layout.InstallDir
            $result = Invoke-FakedInstall -Layout $layout
            $result.Error | Should -Not -BeNullOrEmpty
            $result.Error.Exception.Message | Should -Match (Get-RemedyPattern $layout.DataDir)
            $result.Error.Exception.Message | Should -Not -Match '(?i)another account'
            Get-PlainSnapshot $layout.InstallDir | Should -Be $before
            Should -Invoke Register-ScheduledTask -Times 0 -Exactly
            Should -Invoke Start-ScheduledTask -Times 0 -Exactly
        }

        It 'unregisters the task and names the remedy on -Remove of a data directory <Case>, without starting the task' -ForEach @(
            @{ Case = 'whose config.json names no account'; Shape = 'no-account' }
            @{ Case = 'without config.json'; Shape = 'no-config' }
            @{ Case = 'without state'; Shape = 'no-state' }
        ) {
            $layout = New-FakedLayout -Shape $Shape
            Add-FakedTask
            $before = Get-PlainSnapshot $layout.InstallDir
            $result = Invoke-FakedRemove -Layout $layout
            $result.Error | Should -Not -BeNullOrEmpty
            $result.Error.Exception.Message | Should -Match (Get-RemedyPattern $layout.DataDir)
            $script:Tasks.ContainsKey($taskName) | Should -BeFalse
            Should -Invoke Start-ScheduledTask -Times 0 -Exactly
            Get-PlainSnapshot $layout.InstallDir | Should -Be $before
        }

        It 'keeps config.json while another file of the installer could not be deleted' -Skip:(-not $windows) {
            $layout = New-FakedLayout
            Add-FakedTask
            $pending = Join-Path $layout.DataDir 'token.pending'
            [System.IO.File]::WriteAllText($pending, 'left over')
            $held = Open-Held $pending
            try {
                $result = Invoke-FakedRemove -Layout $layout
            } finally {
                $held.Dispose()
            }
            $result.Error | Should -Not -BeNullOrEmpty
            Test-Path -LiteralPath $layout.Config | Should -BeTrue -Because 'config.json is deleted last'
        }

        # Read as a refusal: accepting it would adopt a list the installer did not set.
        It 'refuses an empty data directory an administrator made, in its own words, before it writes anything' {
            $layout = New-FakedLayout -Shape 'empty'
            $before = Get-PlainSnapshot $layout.InstallDir
            $result = Invoke-FakedInstall -Layout $layout
            $result.Error | Should -Not -BeNullOrEmpty
            $result.Error.Exception.Message | Should -BeLike "*$($layout.DataDir)*"
            $result.Error.Exception.Message | Should -Match '(?i)\bempty\b'
            $result.Error.Exception.Message | Should -Not -Match '(?i)earlier or unfinished'
            Get-PlainSnapshot $layout.InstallDir | Should -Be $before
            Should -Invoke Register-ScheduledTask -Times 0 -Exactly
        }
    }

    Context 'The order and the operator''s view' {
        It 'leaves no data directory when the exporter''s list fails, so that the next install is not refused' {
            $installDir = Join-Path (Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))) 'mirror'
            [void](New-Item -ItemType Directory -Path $installDir -Force)
            $dataDir = Join-Path $installDir 'local'
            $layout = @{ InstallDir = $installDir; DataDir = $dataDir; State = (Join-Path $dataDir 'state'); Config = (Join-Path $dataDir 'config.json') }
            $script:Faked = $layout
            # A fresh data directory: its missing levels are made as plain folders here.
            Mock Get-MissingLevel { if (-not (Test-Path -LiteralPath $Path)) { $Path } }
            Mock Initialize-TrustedDirectory { [void](New-Item -ItemType Directory -Path $Path) }
            Mock Protect-ExporterFile { if ($script:ProtectFails) { throw 'the list did not take' } }
            $script:ProtectFails = $true
            $first = Invoke-FakedInstall -Layout $layout
            $first.Error | Should -Not -BeNullOrEmpty
            Test-Path -LiteralPath $dataDir | Should -BeFalse -Because 'the exporter is copied and protected before the data directory is made'
            $script:ProtectFails = $false
            $second = Invoke-FakedInstall -Layout $layout
            $second.Error | Should -BeNullOrEmpty
        }

        It 'gives the intermediate levels the administrators-only list, and the data directory and state theirs' {
            $root = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
            [void](New-Item -ItemType Directory -Path $root)
            $installDir = Join-Path (Join-Path $root 'Tenko') 'mirror'
            $dataDir = Join-Path $installDir 'local'
            $layout = @{ InstallDir = $installDir; DataDir = $dataDir; State = (Join-Path $dataDir 'state'); Config = (Join-Path $dataDir 'config.json') }
            $script:Faked = $layout
            # Every missing level from the top, as the path check returns them.
            Mock Get-MissingLevel {
                $levels = @()
                $level = $Path
                while ($level -and -not (Test-Path -LiteralPath $level)) { $levels = @($level) + $levels; $level = Split-Path -Parent $level }
                $levels
            }
            $script:Levels = [ordered]@{}
            Mock Initialize-TrustedDirectory { $script:Levels[$Path] = $Sddl; [void](New-Item -ItemType Directory -Path $Path) }
            $result = Invoke-FakedInstall -Layout $layout
            $result.Error | Should -BeNullOrEmpty
            $adminsOnly = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
            @($script:Levels.Keys) | Should -Be @((Join-Path $root 'Tenko'), $installDir, $dataDir, $layout.State)
            $script:Levels[(Join-Path $root 'Tenko')] | Should -Be $adminsOnly
            $script:Levels[$installDir] | Should -Be $adminsOnly
            $script:Levels[$dataDir] | Should -Be "$adminsOnly(A;OICI;0x1200a9;;;$accountSid)"
            $script:Levels[$layout.State] | Should -Be "$adminsOnly(A;;0x1200af;;;$accountSid)(A;OICIIO;0x1301bf;;;$accountSid)"
        }

        It 'names a privileged task account among the causes when the first run did not store the token' {
            $script:TaskResult = 7
            $result = Invoke-FakedInstall -Layout (New-FakedLayout)
            $result.Error | Should -Not -BeNullOrEmpty
            $result.Error.Exception.Message | Should -Match '(?i)privileged group'
            $result.Error.Exception.Message | Should -Match '(?i)batch'
            $result.Error.Exception.Message | Should -Match '(?i)profile|key'
            $result.Error.Exception.Message | Should -Not -Match '(?i)DHCP'
        }

        It 'tells after a healthy install where a refused token shows: the mirror card and the task''s last result' {
            $result = Invoke-FakedInstall -Layout (New-FakedLayout)
            $result.Error | Should -BeNullOrEmpty
            @($result.Records | Where-Object { $_ -match '(?i)mirror card' -and $_ -match '(?i)last result' -and $_ -match '\b5\b' }) | Should -Not -BeNullOrEmpty
        }
    }
}

Describe 'The installer''s file-system functions on real files, not elevated' -Skip:(-not $windows) {
    BeforeAll {
        . $installerPath
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $script:Made = @()
        # Below the system drive's root, where any user may make a folder: no elevation needed.
        function New-RootPath { return (Join-Path ($env:SystemDrive + '\') ('tenko-boundary-' + [guid]::NewGuid().ToString('N'))) }
    }

    AfterEach {
        foreach ($path in @($script:Made)) {
            if (-not $path -or -not (Test-Present $path)) { continue }
            # A list that leaves this user out: as the owner it may grant itself access again.
            if (-not (Test-Link $path)) { $null = icacls.exe $path /grant "*$($me):(OI)(CI)F" /T /C /Q }
            Remove-TestTree $path
        }
        $script:Made = @()
    }

    It 'reads a full protected list back as the same when Windows shows it as D:PAI' {
        $parent = New-SecuredDirectory -Path (New-RootPath) -Sddl "O:$($me)D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$me)"
        $script:Made = @($parent)
        # A level that inherits its list first, so that Set-Acl changes the list, not only flags.
        $level = New-SecuredDirectory -Path (Join-Path $parent 'level') -Sddl "O:$me"
        $sddl = "O:$($me)D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;$me)"
        $acl = Get-Acl -LiteralPath $level
        $acl.SetSecurityDescriptorSddlForm($sddl, 'Owner, Access')
        Set-Acl -LiteralPath $level -AclObject $acl
        (Get-Acl -LiteralPath $level).Sddl | Should -Match 'D:PAI' -Because 'this is the read-back the comparison must accept'
        Test-SameSecurity (Get-Acl -LiteralPath $level) $sddl | Should -BeTrue
    }

    It 'reads a full protected list back as not the same when <Case>' -ForEach @(
        @{ Case = 'another owner was asked for'; Asked = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{0})'; Same = $false }
        @{ Case = 'an unprotected list was asked for'; Asked = 'O:{0}D:(A;OICI;FA;;;SY)(A;OICI;FA;;;{0})'; Same = $false }
        @{ Case = 'one more rule was asked for'; Asked = 'O:{0}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{0})(A;OICI;0x1200a9;;;BU)'; Same = $false }
        @{ Case = 'one rule fewer was asked for'; Asked = 'O:{0}D:P(A;OICI;FA;;;{0})'; Same = $false }
        @{ Case = 'exactly the list it has was asked for (the control)'; Asked = 'O:{0}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{0})'; Same = $true }
    ) {
        $parent = New-SecuredDirectory -Path (New-RootPath) -Sddl "O:$($me)D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;FA;;;$me)"
        $script:Made = @($parent)
        $level = New-SecuredDirectory -Path (Join-Path $parent 'level') -Sddl "O:$($me)D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;$me)"
        Test-SameSecurity (Get-Acl -LiteralPath $level) ($Asked -f $me) | Should -Be ([bool]$Same)
    }

    It 'compares a real task''s State with a string as the remove does' {
        $task = Get-ScheduledTask -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -eq $task) { Set-ItResult -Skipped -Because 'this machine shows this user no scheduled task'; return }
        ($task.State -eq [string]$task.State) | Should -BeTrue -Because 'the CIM enum compares equal to its own name'
        ($task.State -eq 'NoSuchState') | Should -BeFalse
    }

    It 'makes an intermediate level with exactly the protected list asked for, with the real Initialize-TrustedDirectory' {
        # The administrators-only list with this user in the place of Administrators: the
        # function takes the list, so no elevation is needed.
        $parent = New-SecuredDirectory -Path (New-RootPath) -Sddl "O:$($me)D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;FA;;;$me)"
        $script:Made = @($parent)
        $level = Join-Path $parent 'Tenko'
        $sddl = "O:$($me)D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;$me)"
        { Initialize-TrustedDirectory -Path $level -Sddl $sddl } | Should -Not -Throw
        $shape = Get-AclShape (Get-Acl -LiteralPath $level).Sddl
        $shape.Owner | Should -Be $me
        $shape.Protected | Should -BeTrue
        $shape.Entries | Should -Be (Get-AclShape $sddl).Entries
    }

    It 'sets an exporter''s list with the real Set-Acl and accepts its own read-back' {
        # The seam: the list as a parameter, the product's list by default; here the current
        # user is the owner, which needs no elevation.
        $parameter = (Get-Command Protect-ExporterFile).ScriptBlock.Ast.Body.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'Sddl' }
        $parameter | Should -Not -BeNullOrEmpty -Because 'Protect-ExporterFile takes -Sddl'
        $parameter.DefaultValue.Extent.Text | Should -Be '$script:ExporterSddl'
        $file = Join-Path $TestDrive 'Tenko-DhcpMirror.ps1'
        [System.IO.File]::WriteAllText($file, '# exporter')
        $sddl = "O:$($me)D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)(A;;FA;;;$me)"
        { Protect-ExporterFile -Path $file -Sddl $sddl } | Should -Not -Throw
        $shape = Get-AclShape (Get-Acl -LiteralPath $file).Sddl
        $expected = Get-AclShape $sddl
        $shape.Owner | Should -Be $expected.Owner
        $shape.Protected | Should -BeTrue
        $shape.Entries | Should -Be $expected.Entries
    }

    It 'makes a level with its list and refuses one that is already there' {
        $path = New-RootPath
        $script:Made = @($path)
        $sddl = "O:$($me)D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$me)"
        { Initialize-TrustedDirectory -Path $path -Sddl $sddl } | Should -Not -Throw
        $shape = Get-AclShape (Get-Acl -LiteralPath $path).Sddl
        $shape.Owner | Should -Be $me
        $shape.Protected | Should -BeTrue
        $shape.Entries | Should -Be (Get-AclShape $sddl).Entries
        { Initialize-TrustedDirectory -Path $path -Sddl $sddl } | Should -Throw '*appeared while the install ran*'
    }

    It 'passes the system''s own folders and returns the levels still to make' {
        $guid = 'tenko-boundary-' + [guid]::NewGuid().ToString('N')
        $path = Join-Path (Join-Path (Join-Path $env:SystemRoot 'System32') $guid) 'mirror'
        @(Get-MissingLevel $path) | Should -Be @((Split-Path -Parent $path), $path)
        Test-Path -LiteralPath (Split-Path -Parent $path) | Should -BeFalse
    }

    It 'refuses a level that a user made' {
        $path = New-RootPath
        $script:Made = @($path)
        [void](New-Item -ItemType Directory -Path $path)
        { Get-MissingLevel (Join-Path $path 'mirror') } | Should -Throw "*$path is not owned and written by*"
    }

    It 'refuses a level that is a link' {
        $path = New-RootPath
        $target = Join-Path $TestDrive 'target'
        [void](New-Item -ItemType Directory -Path $target)
        $script:Made = @($path)
        New-Junction -Path $path -Target $target
        { Get-MissingLevel (Join-Path $path 'mirror') } | Should -Throw "*$path is a link*"
        Test-Path -LiteralPath (Join-Path $target 'mirror') | Should -BeFalse
    }
}

Describe 'The installer on a real file system (elevated)' -Skip:(-not $elevated) {
    BeforeAll {
        . $installerPath
        # The wait for the task's first run, short here; the task's runs are played by the mocks.
        $script:WaitSeconds = 3
        function New-ScheduledTaskAction { param($Execute, $Argument) return [pscustomobject]@{ Execute = $Execute; Argument = $Argument } }
        function New-ScheduledTaskTrigger { param([switch]$Once, $At, $RepetitionInterval) return [pscustomobject]@{ At = $At; Interval = $RepetitionInterval } }
        function New-ScheduledTaskSettingsSet { param($MultipleInstances, $ExecutionTimeLimit, [switch]$StartWhenAvailable, [switch]$AllowStartIfOnBatteries, [switch]$DontStopIfGoingOnBatteries, [switch]$DontStopOnIdleEnd, $Compatibility) return [pscustomobject]@{ MultipleInstances = $MultipleInstances } }
        function New-ScheduledTaskPrincipal { param($UserId, $LogonType, $RunLevel) return [pscustomobject]@{ UserId = $UserId; LogonType = $LogonType; RunLevel = $RunLevel } }
        function Get-ScheduledTask { [CmdletBinding()] param($TaskName, $TaskPath) }
        function Unregister-ScheduledTask { [CmdletBinding(SupportsShouldProcess)] param($TaskName, $TaskPath) $null = $PSCmdlet.ShouldProcess($TaskName) }
        function Register-ScheduledTask { param($TaskName, $TaskPath, $Action, $Trigger, $Settings, $Principal, $User, $Password, $RunLevel) }
        function Start-ScheduledTask { param($TaskName, $TaskPath) }
        function Stop-ScheduledTask { [CmdletBinding()] param($TaskName, $TaskPath) }
        function Get-ScheduledTaskInfo { param($TaskName, $TaskPath) }

        Mock Resolve-AccountSid { [System.Security.Principal.SecurityIdentifier]::new($script:AccountSid) }
        Mock Get-ScheduledTask {
            if ($TaskName) { if ($script:Tasks.ContainsKey($TaskName)) { $script:Tasks[$TaskName] } }
            else { @($script:Tasks.Values) }
        }
        Mock Register-ScheduledTask {
            $script:Tasks[$TaskName] = [pscustomobject]@{ TaskName = $TaskName; TaskPath = $TaskPath; State = 'Ready'; Actions = @([pscustomobject]@{ Execute = $Action.Execute; Arguments = $Action.Argument }) }
            if ($script:OnRegister) { & $script:OnRegister }
            $script:Tasks[$TaskName]
        }
        Mock Unregister-ScheduledTask { [void]$script:Tasks.Remove($TaskName) }
        Mock Start-ScheduledTask { if ($script:OnTaskStart) { & $script:OnTaskStart } }
        Mock Stop-ScheduledTask {}
        Mock Get-ScheduledTaskInfo { & $script:TaskInfo }

        $taskName = 'Tenko DHCP mirror boundary test'
        $finished = { [pscustomobject]@{ LastRunTime = (Get-Date).AddMinutes(10); LastTaskResult = [uint32]0 } }

        function Get-Layout {
            param([string]$Root)
            $installDir = Join-Path (Join-Path (Join-Path $Root 'pf') 'Tenko') 'mirror'
            $dataDir = Join-Path $installDir 'local'
            return @{ Root = $Root; ProgramFiles = (Join-Path $Root 'pf'); Tenko = (Join-Path (Join-Path $Root 'pf') 'Tenko'); InstallDir = $installDir; DataDir = $dataDir; State = (Join-Path $dataDir 'state') }
        }

        function Invoke-Install {
            param([hashtable]$Layout, [string]$Token, [string]$Sid = $accountSid, [string]$InstallDir = $Layout.InstallDir, [string]$DataDir = $Layout.DataDir)
            $script:AccountSid = $Sid
            $install = @{
                Url = 'https://tenko1.corp.example.test:8443'; MirrorId = 'm1'; Fingerprint = ('ab' * 32); Account = 'CORP\gmsa-mirror$'
                PowerShell = 'powershell.exe'; InstallDir = $InstallDir; DataDir = $DataDir; TaskName = $taskName; TaskPath = '\Tenko\'
                SourceDir = $mirrorDir; SkipDryRun = $true
            }
            if ($Token) { $install.Token = ConvertTo-SecureString -String $Token -AsPlainText -Force }
            return (Invoke-Captured { Install-Mirror @install })
        }

        function Invoke-Remove {
            param([hashtable]$Layout)
            return (Invoke-Captured { Remove-Mirror -InstallDir $Layout.InstallDir -DataDir $Layout.DataDir -TaskName $taskName -TaskPath '\Tenko\' -Confirm:$false })
        }
    }

    BeforeEach {
        $script:Tasks = @{}
        $script:OnRegister = $null
        $script:OnTaskStart = $null
        $script:TaskInfo = $finished
        $script:Held = [System.Collections.Generic.List[System.IO.FileStream]]::new()
        $root = New-TrustedRoot
        $layout = Get-Layout $root
        # The blocks the mocks run read the layout from here.
        $script:Layout = $layout
        [void](New-SecuredDirectory -Path $layout.ProgramFiles -Sddl 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
    }

    AfterEach {
        foreach ($stream in $script:Held) { $stream.Dispose() }
        Remove-TestTree $root
    }

    Context 'A fresh install' {
        It 'gives each level the owner and access list of the layout and leaves no plain token behind' {
            $script:OnTaskStart = {
                $script:SeenPending = @{ DataDir = (Test-Path -LiteralPath (Join-Path $script:Layout.DataDir 'token.pending')); State = (Test-Present (Join-Path $script:Layout.State 'token.pending')) }
            }
            $result = Invoke-Install -Layout $layout -Token 'tnk-boundary-token'
            $result.Error | Should -BeNullOrEmpty
            $data = Get-AclShape (Get-Acl -LiteralPath $layout.DataDir).Sddl
            $expected = Get-AclShape "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;$accountSid)"
            $data.Owner | Should -Be 'S-1-5-32-544'
            $data.Protected | Should -BeTrue
            $data.Entries | Should -Be $expected.Entries
            $state = Get-AclShape (Get-Acl -LiteralPath $layout.State).Sddl
            $expected = Get-AclShape "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200af;;;$accountSid)(A;OICIIO;0x1301bf;;;$accountSid)"
            $state.Owner | Should -Be 'S-1-5-32-544'
            $state.Protected | Should -BeTrue
            $state.Entries | Should -Be $expected.Entries
            $expected = Get-AclShape 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
            foreach ($level in $layout.Tenko, $layout.InstallDir) {
                $shape = Get-AclShape (Get-Acl -LiteralPath $level).Sddl
                $shape.Owner | Should -Be 'S-1-5-32-544'
                $shape.Protected | Should -BeTrue -Because "$level gets its own list, not the one of Program Files"
                $shape.Entries | Should -Be $expected.Entries -Because "$level is for SYSTEM and Administrators only"
            }
            $script:SeenPending.DataDir | Should -BeTrue -Because 'the token waits in the data directory while the task runs'
            $script:SeenPending.State | Should -BeFalse
            Test-Present (Join-Path $layout.DataDir 'token.pending') | Should -BeFalse
            Test-Present (Join-Path $layout.State 'token.pending') | Should -BeFalse
        }

        It 'hands the token over in the data directory: the account may read it and not delete it, and the install reports it stored' {
            $script:OnTaskStart = {
                $pending = Join-Path $script:Layout.DataDir 'token.pending'
                $script:Seen = @{
                    Exists = (Test-Path -LiteralPath $pending)
                    Account = $(if (Test-Path -LiteralPath $pending) { Get-GrantedMask -Path $pending -Sids @($script:AccountSid) } else { -1 })
                    Others = $(if (Test-Path -LiteralPath $pending) { Get-GrantedMask -Path $pending -Sids @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545') } else { -1 })
                    Parent = (Get-GrantedMask -Path $script:Layout.DataDir -Sids @($script:AccountSid))
                }
            }
            $result = Invoke-Install -Layout $layout -Token 'tnk-boundary-token'
            $result.Error | Should -BeNullOrEmpty
            $script:Seen.Exists | Should -BeTrue
            ($script:Seen.Account -band $right.ReadData) | Should -Not -Be 0
            ($script:Seen.Account -band ($right.Delete -bor $right.AddFile -bor $right.AddSubdirectory -bor $right.WriteDac -bor $right.WriteOwner)) | Should -Be 0
            $script:Seen.Others | Should -Be 0 -Because 'only SYSTEM, Administrators and the account may read the plain token'
            ($script:Seen.Parent -band $right.DeleteChild) | Should -Be 0 -Because 'the account cannot delete the file through its folder either'
            $result.Text | Should -Match '\bstored\b'
            Test-Present (Join-Path $layout.DataDir 'token.pending') | Should -BeFalse
        }

        It 'lets the account add and delete files in state but not rename or delete state itself' {
            $result = Invoke-Install -Layout $layout
            $result.Error | Should -BeNullOrEmpty
            $onState = Get-GrantedMask -Path $layout.State -Sids @($accountSid)
            $onData = Get-GrantedMask -Path $layout.DataDir -Sids @($accountSid)
            ($onState -band $right.AddFile) | Should -Not -Be 0 -Because 'the account creates its files in state'
            ($onState -band ($right.Delete -bor $right.WriteDac -bor $right.WriteOwner)) | Should -Be 0 -Because 'the account may not delete, rename or re-ACL state'
            ($onData -band ($right.DeleteChild -bor $right.AddFile -bor $right.AddSubdirectory)) | Should -Be 0 -Because 'renaming or deleting state through the data directory is denied'
            (Get-AclShape (Get-Acl -LiteralPath $layout.State).Sddl).Owner | Should -Be 'S-1-5-32-544' -Because 'an owner may change the list'
            $file = Join-Path $layout.State 'mirror-20990101.log'
            [System.IO.File]::WriteAllText($file, 'a line')
            $onFile = Get-GrantedMask -Path $file -Sids @($accountSid)
            ($onFile -band $right.Delete) | Should -Not -Be 0 -Because 'the account deletes its own files'
            ($onFile -band $right.AddFile) | Should -Not -Be 0 -Because 'the account writes its own files'
        }

        It 'stops naming the batch logon right when the task never starts, and deletes the plain token' {
            $script:TaskInfo = { [pscustomobject]@{ LastRunTime = (Get-Date).AddHours(-1); LastTaskResult = [uint32]267011 } }
            $script:OnTaskStart = { $script:SeenPending = Test-Path -LiteralPath (Join-Path $script:Layout.DataDir 'token.pending') }
            $result = Invoke-Install -Layout $layout -Token 'tnk-boundary-token'
            $result.Error | Should -Not -BeNullOrEmpty
            $result.Error.Exception.Message | Should -Match 'never started.*SeBatchLogonRight'
            $script:SeenPending | Should -BeTrue -Because 'the token waited in the data directory'
            Test-Present (Join-Path $layout.DataDir 'token.pending') | Should -BeFalse
        }

        It 'keeps waiting while the task still runs (0x41301), then warns, deletes the plain token and fails' {
            $script:TaskInfo = { [pscustomobject]@{ LastRunTime = (Get-Date).AddMinutes(10); LastTaskResult = [uint32]0x41301 } }
            $result = Invoke-Install -Layout $layout -Token 'tnk-boundary-token'
            $result.Error | Should -Not -BeNullOrEmpty
            $result.Records | Where-Object { $_ -like 'warning: *' } | Should -Not -BeNullOrEmpty
            Should -Invoke Get-ScheduledTaskInfo -Times 2 -Because 'an outcome of another run, or of a run still going, is not the answer'
            Test-Present (Join-Path $layout.DataDir 'token.pending') | Should -BeFalse
            Test-Present (Join-Path $layout.State 'token.pending') | Should -BeFalse
        }
    }

    Context 'The exporter''s access list' {
        BeforeAll {
            function Assert-ExporterList {
                param([string]$Path)
                $shape = Get-AclShape (Get-Acl -LiteralPath $Path).Sddl
                $expected = Get-AclShape $exporterSddl
                $shape.Owner | Should -Be $expected.Owner
                $shape.Protected | Should -BeTrue
                $shape.Entries | Should -Be $expected.Entries
            }
        }

        It 'gives the exporter read and execute for Users and nothing more, below a parent for administrators only' {
            $result = Invoke-Install -Layout $layout -Token 'tnk-boundary-token'
            $result.Error | Should -BeNullOrEmpty
            Assert-ExporterList (Join-Path $layout.InstallDir 'Tenko-DhcpMirror.ps1')
        }

        It 'repairs the list of an exporter already there' {
            (Invoke-Install -Layout $layout).Error | Should -BeNullOrEmpty
            $file = Join-Path $layout.InstallDir 'Tenko-DhcpMirror.ps1'
            $acl = Get-Acl -LiteralPath $file
            $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;BU)')
            Set-Acl -LiteralPath $file -AclObject $acl
            $result = Invoke-Install -Layout $layout -Token 'tnk-boundary-token'
            $result.Error | Should -BeNullOrEmpty
            Assert-ExporterList $file
        }
    }

    Context 'A level the installer does not trust' {
        It 'refuses <Level> when it is <Kind>, before it writes anything' -ForEach @(
            @{ Level = 'Tenko'; Kind = 'owned by a user' }
            @{ Level = 'mirror'; Kind = 'owned by a user' }
            @{ Level = 'the data directory'; Kind = 'owned by a user' }
            @{ Level = 'Tenko'; Kind = 'a junction' }
            @{ Level = 'mirror'; Kind = 'a junction' }
            @{ Level = 'the data directory'; Kind = 'a junction' }
        ) {
            $canary = New-Canary $root
            $planted = switch ($Level) { 'Tenko' { $layout.Tenko } 'mirror' { $layout.InstallDir } default { $layout.DataDir } }
            # The levels above the planted one, as an earlier trusted install left them.
            $above = $layout.ProgramFiles
            foreach ($name in $planted.Substring($layout.ProgramFiles.Length).Trim('\').Split('\') | Select-Object -SkipLast 1) {
                $above = Join-Path $above $name
                [void](New-SecuredDirectory -Path $above -Sddl 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
            }
            if ($Kind -eq 'a junction') { New-Junction -Path $planted -Target $canary }
            else {
                $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
                [void](New-SecuredDirectory -Path $planted -Sddl "O:$($me)D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
            }
            $canaryBefore = Get-TreeSnapshot $canary
            $before = Get-TreeSnapshot $root
            $result = Invoke-Install -Layout $layout -Token 'tnk-boundary-token'
            $result.Error | Should -Not -BeNullOrEmpty
            $result.Error.Exception.Message | Should -BeLike "*$planted*" -Because 'the refusal names the level'
            Get-TreeSnapshot $root | Should -Be $before
            Get-TreeSnapshot $canary | Should -Be $canaryBefore
            Should -Invoke Register-ScheduledTask -Times 0 -Exactly
        }

        It 'refuses a data directory below a parent where Users may create folders' {
            $shared = New-SecuredDirectory -Path (Join-Path $root 'pd') -Sddl 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;CI;0x4;;;BU)'
            $dataDir = Join-Path (Join-Path (Join-Path $shared 'Tenko') 'mirror') 'local'
            $before = Get-TreeSnapshot $root
            $result = Invoke-Install -Layout $layout -DataDir $dataDir -Token 'tnk-boundary-token'
            $result.Error | Should -Not -BeNullOrEmpty
            $result.Error.Exception.Message | Should -BeLike "*$shared*"
            Get-TreeSnapshot $root | Should -Be $before
            Should -Invoke Register-ScheduledTask -Times 0 -Exactly
        }

        It 'refuses a re-install for another account than the one in the configuration, touching nothing' {
            (Invoke-Install -Layout $layout).Error | Should -BeNullOrEmpty
            $before = Get-TreeSnapshot $root
            $result = Invoke-Install -Layout $layout -Sid 'S-1-5-21-1-2-3-1201' -Token 'tnk-boundary-token'
            $result.Error | Should -Not -BeNullOrEmpty
            $result.Error.Exception.Message | Should -BeLike '*-Remove*'
            Get-TreeSnapshot $root | Should -Be $before
            Should -Invoke Register-ScheduledTask -Times 1 -Exactly -Because 'only the first install registered the task'
        }
    }

    Context 'A link in state' {
        It 're-installs without following a state that is a link to a canary' {
            (Invoke-Install -Layout $layout).Error | Should -BeNullOrEmpty
            $canary = New-Canary $root
            [System.IO.Directory]::Delete($layout.State)
            New-Junction -Path $layout.State -Target $canary
            $before = Get-TreeSnapshot $canary
            $script:Held.Add((Open-Held (Join-Path $canary 'state.json')))
            $result = Invoke-Install -Layout $layout -Token 'tnk-boundary-token'
            foreach ($stream in $script:Held) { $stream.Dispose() }
            $script:Held.Clear()
            $result.Error | Should -BeNullOrEmpty -Because 'a re-install never looks into state'
            Get-TreeSnapshot $canary | Should -Be $before
            Test-Link $layout.State | Should -BeTrue -Because 'only -Remove removes the link'
        }

        It 're-installs without following a link inside state' {
            (Invoke-Install -Layout $layout).Error | Should -BeNullOrEmpty
            $canary = New-Canary $root
            New-Junction -Path (Join-Path $layout.State 'link') -Target $canary
            $before = Get-TreeSnapshot $canary
            $result = Invoke-Install -Layout $layout -Token 'tnk-boundary-token'
            $result.Error | Should -BeNullOrEmpty
            Get-TreeSnapshot $canary | Should -Be $before
            Test-Link (Join-Path $layout.State 'link') | Should -BeTrue
        }

        It 'waits for the first run without following a state that becomes a link while the task is registered' {
            $canary = New-Canary $root
            $script:Canary = $canary
            $before = Get-TreeSnapshot $canary
            # The account's move: state made a link once it exists (here the folder is moved
            # aside, which also works where an installer left a file in it).
            $script:OnRegister = {
                [System.IO.Directory]::Move($script:Layout.State, $script:Layout.State + '.aside')
                New-Junction -Path $script:Layout.State -Target $script:Canary
                $script:Held.Add((Open-Held (Join-Path $script:Canary 'mirror-20990101.log')))
            }
            $result = Invoke-Install -Layout $layout -Token 'tnk-boundary-token'
            foreach ($stream in $script:Held) { $stream.Dispose() }
            $script:Held.Clear()
            $result.Error | Should -BeNullOrEmpty -Because 'the outcome comes from the scheduler, not from state'
            Get-TreeSnapshot $canary | Should -Be $before
            Test-Link $layout.State | Should -BeTrue
        }

        It 'removes a state that is a link, and only the link' {
            (Invoke-Install -Layout $layout).Error | Should -BeNullOrEmpty
            $canary = New-Canary $root
            [System.IO.Directory]::Delete($layout.State)
            New-Junction -Path $layout.State -Target $canary
            $before = Get-TreeSnapshot $canary
            $script:Held.Add((Open-Held (Join-Path $canary 'state.json')))
            $result = Invoke-Remove -Layout $layout
            foreach ($stream in $script:Held) { $stream.Dispose() }
            $script:Held.Clear()
            $result.Error | Should -BeNullOrEmpty -Because 'removing the link is all -Remove does to state'
            Get-TreeSnapshot $canary | Should -Be $before
            Test-Present $layout.State | Should -BeFalse
        }

        It 'leaves a link inside state on -Remove, names state and fails, and the canary is untouched' {
            (Invoke-Install -Layout $layout).Error | Should -BeNullOrEmpty
            $canary = New-Canary $root
            New-Junction -Path (Join-Path $layout.State 'link') -Target $canary
            $before = Get-TreeSnapshot $canary
            $result = Invoke-Remove -Layout $layout
            $result.Error | Should -Not -BeNullOrEmpty
            $result.Error.Exception.Message | Should -BeLike "*$($layout.State)*"
            Get-TreeSnapshot $canary | Should -Be $before
            Test-Link (Join-Path $layout.State 'link') | Should -BeTrue
        }
    }

    Context 'A remove' {
        It 'removes the task and the data directory after the forget run' {
            (Invoke-Install -Layout $layout).Error | Should -BeNullOrEmpty
            # A file of the account's in state, which its forget run deletes.
            [System.IO.File]::WriteAllText((Join-Path $layout.State 'token.dpapi'), 'sealed')
            $script:OnTaskStart = {
                $script:SeenForget = Test-Path -LiteralPath (Join-Path $script:Layout.DataDir 'forget')
                [System.IO.File]::Delete((Join-Path $script:Layout.State 'token.dpapi'))
            }
            $script:SeenForget = $null
            $result = Invoke-Remove -Layout $layout
            $result.Error | Should -BeNullOrEmpty
            $script:SeenForget | Should -BeTrue -Because 'the installer tells the task to forget, then starts it'
            $script:Tasks.ContainsKey($taskName) | Should -BeFalse
            Test-Present $layout.DataDir | Should -BeFalse
        }

        It 'leaves state in place and names it when the forget run fails, after deleting its own files' {
            (Invoke-Install -Layout $layout).Error | Should -BeNullOrEmpty
            [System.IO.File]::WriteAllText((Join-Path $layout.State 'token.dpapi'), 'sealed')
            [System.IO.File]::WriteAllText((Join-Path $layout.DataDir 'token.pending'), 'left over')
            # The account is disabled: the run ends at once with an error and deletes nothing.
            $script:TaskInfo = { [pscustomobject]@{ LastRunTime = (Get-Date).AddMinutes(10); LastTaskResult = [uint32]2147943731 } }
            $result = Invoke-Remove -Layout $layout
            $result.Error | Should -Not -BeNullOrEmpty
            $result.Error.Exception.Message | Should -BeLike "*$($layout.State)*"
            foreach ($name in 'config.json', 'token.pending', 'forget') { Test-Present (Join-Path $layout.DataDir $name) | Should -BeFalse -Because "$name is the installer's" }
            Test-Path -LiteralPath (Join-Path $layout.State 'token.dpapi') | Should -BeTrue -Because 'the installer never deletes inside state'
        }
    }

    Context 'An upgrade from the earlier layout' {
        It 'leaves the earlier layout alone and points the task at the new data directory' {
            $old = Join-Path (Join-Path (Join-Path $root 'pd') 'Tenko') 'mirror'
            [void](New-Item -ItemType Directory -Path (Join-Path $old 'state') -Force)
            [System.IO.File]::WriteAllText((Join-Path $old 'config.json'), '{"url":"https://tenko1.corp.example.test:8443","mirror":"m0","fingerprint":"AB"}')
            foreach ($name in 'token.dpapi', 'state.json', 'mirror-20261211.log') { [System.IO.File]::WriteAllText((Join-Path (Join-Path $old 'state') $name), "old $name") }
            $canary = New-Canary $root
            New-Junction -Path (Join-Path (Join-Path $old 'state') 'link') -Target $canary
            $oldBefore = Get-TreeSnapshot (Join-Path $root 'pd')
            $canaryBefore = Get-TreeSnapshot $canary
            $saved = $env:ProgramData
            try {
                $env:ProgramData = Join-Path $root 'pd'
                $result = Invoke-Install -Layout $layout -Token 'tnk-boundary-token'
            } finally {
                $env:ProgramData = $saved
            }
            $result.Error | Should -BeNullOrEmpty
            Get-TreeSnapshot (Join-Path $root 'pd') | Should -Be $oldBefore
            Get-TreeSnapshot $canary | Should -Be $canaryBefore
            $script:Tasks[$taskName].Actions[0].Arguments | Should -BeLike "*-ConfigPath `"$(Join-Path $layout.DataDir 'config.json')`"*"
        }
    }
}

Describe 'The exporter''s dry run and state' {
    BeforeAll {
        . $exporterPath
        . (Join-Path $PSScriptRoot 'Fixtures.ps1')
        Install-DhcpServerMock
        Mock Test-WindowsHost { $false }
        $config = '{"url":"https://tenko1.corp.example.test:8443","mirror":"m1","fingerprint":"AB"}'
        function New-DataDir {
            param([string]$Name)
            $dir = Join-Path $TestDrive $Name
            [void](New-Item -ItemType Directory -Path (Join-Path $dir 'state') -Force)
            Set-Content -LiteralPath (Join-Path $dir 'config.json') -Value $config -Encoding ASCII
            return $dir
        }
    }

    It 'does not read the sequence state or any path in state on -Once' {
        $data = New-DataDir 'once'
        $script:BoundaryState = Join-Path $data 'state'
        Set-Content -LiteralPath (Join-Path $script:BoundaryState 'state.json') -Value '{"last_sequence":42}' -Encoding ASCII
        $script:Touched = [System.Collections.Generic.List[string]]::new()
        $inState = { @(@($LiteralPath) + @($Path) | Where-Object { $_ -and ([string]$_).StartsWith($script:BoundaryState, [System.StringComparison]::OrdinalIgnoreCase) }).Count -gt 0 }
        Mock Read-MirrorState { $script:Touched.Add('Read-MirrorState'); [ordered]@{ last_sequence = [uint64]0 } }
        foreach ($command in 'Test-Path', 'Get-Item', 'Get-ChildItem', 'Get-Content', 'Set-Content', 'Add-Content', 'Remove-Item') {
            Mock $command -ParameterFilter $inState { $script:Touched.Add("$command $LiteralPath$Path"); throw "the dry run touched $LiteralPath$Path" }
        }
        $json = @(Invoke-MirrorRun -Once -ConfigPath (Join-Path $data 'config.json') -ServerName 'dc1.corp.example.test' 3>$null) -join "`n"
        ($json | ConvertFrom-Json).format | Should -Be 1
        @($script:Touched) | Should -BeNullOrEmpty
        Should -Invoke Read-MirrorState -Times 0 -Exactly
    }

    It 'leaves a state that is a link to a canary unread on -Once' -Skip:(-not $windows) {
        $data = New-DataDir 'once-link'
        $canary = New-Canary $TestDrive 'once-canary'
        [System.IO.Directory]::Delete((Join-Path $data 'state'))
        New-Junction -Path (Join-Path $data 'state') -Target $canary
        $before = Get-TreeSnapshot $canary
        $held = Open-Held (Join-Path $canary 'state.json')
        try {
            $output = @(Invoke-MirrorRun -Once -ConfigPath (Join-Path $data 'config.json') -ServerName 'dc1.corp.example.test' 3>&1)
        } finally {
            $held.Dispose()
            Remove-TestTree (Join-Path $data 'state')
        }
        $warnings = @($output | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { $_.Message })
        $warnings -join "`n" | Should -Not -Match 'state' -Because 'the dry run never opens state.json'
        (@($output | Where-Object { $_ -is [string] }) -join "`n" | ConvertFrom-Json).format | Should -Be 1
        Get-TreeSnapshot $canary | Should -Be $before
    }

    It 'ends with 7 when it refuses before storing a pending token' {
        $data = New-DataDir 'refused'
        Set-Content -LiteralPath (Join-Path $data 'token.pending') -Value 'tnk-boundary-token' -Encoding ASCII
        Mock Test-WindowsHost { $true }
        Mock Get-IdentityGroup { @([pscustomobject]@{ Sid = 'S-1-5-21-1-2-3-512'; Name = 'CORP\Domain Admins' }) }
        Mock Read-DhcpServer { throw 'must not read' }
        $script:ExitCode = 1
        { Invoke-MirrorRun -ConfigPath (Join-Path $data 'config.json') 3>$null } | Should -Throw '*CORP\Domain Admins*'
        $script:ExitCode | Should -Be 7
        Test-Path -LiteralPath (Join-Path (Join-Path $data 'state') 'token.dpapi') | Should -BeFalse
    }

    It 'forgets its own files when told to, keeps everything else, stores no token and pushes nothing' {
        $data = New-DataDir 'forget'
        $state = Join-Path $data 'state'
        # A token.pending in state is not the exporter's: no layout puts one there (row 30).
        foreach ($name in 'token.dpapi', 'state.json', 'mirror-20261211.log', 'token.pending', 'notes.txt') { Set-Content -LiteralPath (Join-Path $state $name) -Value "x $name" -Encoding ASCII }
        Set-Content -LiteralPath (Join-Path $data 'token.pending') -Value 'tnk-boundary-token' -Encoding ASCII
        Set-Content -LiteralPath (Join-Path $data 'forget') -Value '' -Encoding ASCII
        Mock Invoke-MirrorPush { throw 'pushed' }
        $script:ExitCode = 1
        { Invoke-MirrorRun -ConfigPath (Join-Path $data 'config.json') -ServerName 'dc1.corp.example.test' 3>$null } | Should -Not -Throw
        $script:ExitCode | Should -Be 0
        @(Get-ChildItem -LiteralPath $state -Force | ForEach-Object { $_.Name }) | Should -Be @('notes.txt', 'token.pending')
        Should -Invoke Invoke-MirrorPush -Times 0 -Exactly
    }

    It 'ends a hand-over run with 0 once it has sealed the token, without a read or a push' {
        $data = New-DataDir 'handover'
        Set-Content -LiteralPath (Join-Path $data 'token.pending') -Value 'tnk-boundary-token' -Encoding ASCII
        # The sealing itself is row 11's test; here it succeeds.
        Mock Save-PendingToken { $true }
        Mock Read-DhcpServer { throw 'read the DHCP server' }
        Mock Invoke-MirrorPush { throw 'pushed' }
        $script:ExitCode = 1
        { Invoke-MirrorRun -ConfigPath (Join-Path $data 'config.json') -ServerName 'dc1.corp.example.test' 3>$null } | Should -Not -Throw
        $script:ExitCode | Should -Be 0
        Should -Invoke Read-DhcpServer -Times 0 -Exactly
        Should -Invoke Invoke-MirrorPush -Times 0 -Exactly
    }

    It 'logs a failed seal into its log in state and ends with 7, without the token in the log' {
        $data = New-DataDir 'seal-failed'
        Set-Content -LiteralPath (Join-Path $data 'token.pending') -Value 'tnk-seal-7f3a9c' -Encoding ASCII
        # The real seal fails where it writes: token.dpapi is a folder.
        [void](New-Item -ItemType Directory -Path (Join-Path (Join-Path $data 'state') 'token.dpapi'))
        Mock Read-DhcpServer { throw 'must not read' }
        $script:ExitCode = 1
        try { Invoke-MirrorRun -ConfigPath (Join-Path $data 'config.json') -ServerName 'dc1.corp.example.test' 3>$null } catch { Write-Verbose "the run failed: $($_.Exception.Message)" }
        $script:ExitCode | Should -Be 7
        $logs = @(Get-ChildItem -LiteralPath (Join-Path $data 'state') -Filter 'mirror-*.log')
        $logs | Should -Not -BeNullOrEmpty -Because 'the account writes its log in state'
        $text = ($logs | ForEach-Object { [System.IO.File]::ReadAllText($_.FullName) }) -join "`n"
        $text | Should -Match 'token not stored: .*token\.dpapi' -Because 'the log names the failed seal and its reason'
        $text | Should -Not -Match 'tnk-seal-7f3a9c'
    }

    It 'keeps the seal''s error when the log cannot be written, and warns about the log' {
        $data = New-DataDir 'seal-and-log-failed'
        Set-Content -LiteralPath (Join-Path $data 'token.pending') -Value 'tnk-boundary-token' -Encoding ASCII
        Mock Save-PendingToken { throw 'the seal failed' }
        Mock Write-MirrorLog { throw 'the log failed' }
        Mock Write-Warning {}
        Mock Read-DhcpServer { throw 'must not read' }
        { Invoke-MirrorRun -ConfigPath (Join-Path $data 'config.json') -ServerName 'dc1.corp.example.test' } | Should -Throw 'the seal failed'
        Should -Invoke Write-Warning -Times 1 -Exactly -ParameterFilter { $Message -eq 'the log could not be written: the log failed' }
    }

    It 'refuses a privileged account before it forgets, takes a token or logs into state' {
        $data = New-DataDir 'privileged-forget'
        foreach ($name in 'token.dpapi', 'state.json', 'mirror-20261211.log') { Set-Content -LiteralPath (Join-Path (Join-Path $data 'state') $name) -Value "x $name" -Encoding ASCII }
        Set-Content -LiteralPath (Join-Path $data 'token.pending') -Value 'tnk-boundary-token' -Encoding ASCII
        Set-Content -LiteralPath (Join-Path $data 'forget') -Value '' -Encoding ASCII
        Mock Test-WindowsHost { $true }
        Mock Get-IdentityGroup { @([pscustomobject]@{ Sid = 'S-1-5-21-1-2-3-512'; Name = 'CORP\Domain Admins' }) }
        Mock Read-DhcpServer { throw 'must not read' }
        $before = Get-PlainSnapshot $data
        { Invoke-MirrorRun -ConfigPath (Join-Path $data 'config.json') 3>$null } | Should -Throw '*CORP\Domain Admins*'
        Get-PlainSnapshot $data | Should -Be $before
    }

    It 'logs no refusal into state' {
        $data = New-DataDir 'privileged-log'
        Mock Test-WindowsHost { $true }
        Mock Get-IdentityGroup { @([pscustomobject]@{ Sid = 'S-1-5-21-1-2-3-512'; Name = 'CORP\Domain Admins' }) }
        Mock Read-DhcpServer { throw 'must not read' }
        { Invoke-MirrorRun -ConfigPath (Join-Path $data 'config.json') 3>$null } | Should -Throw '*CORP\Domain Admins*'
        @(Get-ChildItem -LiteralPath (Join-Path $data 'state') -Force) | Should -BeNullOrEmpty
    }

    It 'seals a pending token from the data directory for this account on every run and leaves the plain file to the installer' -Skip:(-not $windows) {
        $data = New-DataDir 'sealed'
        Set-Content -LiteralPath (Join-Path $data 'token.pending') -Value 'tnk-boundary-token' -Encoding ASCII -NoNewline
        Mock Invoke-MirrorPush { [ordered]@{ status = 200; sequence = 1; changed = $true; code = ''; detail = ''; last = $null } }
        foreach ($run in 1, 2) {
            Remove-Item -LiteralPath (Join-Path (Join-Path $data 'state') 'token.dpapi') -ErrorAction SilentlyContinue
            $script:ExitCode = 1
            Invoke-MirrorRun -ConfigPath (Join-Path $data 'config.json') -ServerName 'dc1.corp.example.test' 3>$null
            $script:ExitCode | Should -Be 0
            $sealed = Get-Content -LiteralPath (Join-Path (Join-Path $data 'state') 'token.dpapi') -Raw
            $sealed | Should -Not -Match 'tnk-boundary-token'
            $secure = ConvertTo-SecureString -String $sealed.Trim()
            [System.Net.NetworkCredential]::new('', $secure).Password | Should -Be 'tnk-boundary-token'
            Test-Path -LiteralPath (Join-Path $data 'token.pending') | Should -BeTrue -Because 'the account cannot delete it; the installer does'
        }
    }
}
