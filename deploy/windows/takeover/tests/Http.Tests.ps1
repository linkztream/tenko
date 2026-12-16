# The HTTP helper and the TLS check (MIG-17): JSON only, no redirect, size and time capped,
# the root built from the presented certificates by signature verification with the host
# name matched, and the check run as a script block on both editions. A TLS server on a
# loopback port answers what each test sets. Windows PowerShell's server side (Schannel)
# sends the leaf alone, so there the chain is checked by its own tests below and the
# handshake's check is answered for the server's chain; PowerShell 7 sends the whole chain,
# which on Windows passes through the user's intermediate store while the server runs.

BeforeDiscovery {
    $core = $PSVersionTable.PSEdition -eq 'Core'
}

BeforeAll {
    . (Join-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..') -ChildPath 'Tenko-Takeover.ps1')
    . (Join-Path $PSScriptRoot 'TestTls.ps1')
    $script:TkVersion = '0.0.0-test'
    $ca = Get-TestCertificate -Subject 'Tenko CA' -Ca
    $leaf = Get-TestCertificate -Subject 'localhost' -Issuer $ca -Names 'localhost' -Addresses '127.0.0.1'
    $otherCa = Get-TestCertificate -Subject 'Interceptor CA' -Ca
    $otherLeaf = Get-TestCertificate -Subject 'localhost' -Issuer $otherCa -Names 'localhost'
    $caPin = ConvertTo-TkHex (Get-TkSha256 $ca.RawData)
    $otherPin = ConvertTo-TkHex (Get-TkSha256 $otherCa.RawData)
    $core = $PSVersionTable.PSEdition -eq 'Core'
    $server = Open-TestTlsServer -Certificate $leaf -Chain $(if ($core) { @($ca) } else { @() })
    $mocked = @($leaf.Thumbprint, $otherLeaf.Thumbprint)
    if (-not $core) {
        # The handshake's check only (Schannel reports the leaf's chain as untrusted there);
        # the chain's own tests below pass other errors and reach the real function.
        Mock Test-TkServerChain -ParameterFilter { $mocked -contains $Leaf.Thumbprint -and ($Errors -band [System.Net.Security.SslPolicyErrors]::RemoteCertificateChainErrors) -ne 0 } {
            $root = $(if ($Leaf.Thumbprint -eq $otherLeaf.Thumbprint) { $otherPin } else { $caPin })
            @{ Ok = ($Pinned -eq '' -or $Pinned -eq $root); RootSha256 = $root; Failure = 'the chain ends in another root than the pinned one'; MachineTrusted = $false }
        }
    }
    function Use-TestConnection {
        param([string]$Pinned = '')
        $script:TkConn.Host = 'localhost'
        $script:TkConn.Port = $server.port
        $script:TkConn.Address = [System.Net.IPAddress]::Loopback
        $script:TkConn.Local = $null
        $script:TkConn.Pinned = $Pinned
        $script:TkConn.Session = $null
    }
    function Get-RequestText { [System.Text.Encoding]::ASCII.GetString([byte[]]$server.request) }
}

AfterAll { Close-TestTlsServer $server }

Describe 'The request' {
    BeforeEach { Use-TestConnection; $server.delayMs = 0 }

    It 'is HTTP/1.0 to the fixed path, JSON, with the session as a bearer and the body as given' {
        $server.answer = Get-TestAnswer -Body '{"a":1}'
        $secret = [securestring]::new(); foreach ($c in 'tnka_0123456789abcdefABCDEF'.ToCharArray()) { $secret.AppendChar($c) }
        $script:TkConn.Session = $secret
        $answer = Invoke-TkHttp -Method POST -Path '/api/v1/migrate/mirrors' -Body ([System.Text.Encoding]::ASCII.GetBytes('{"x":true}'))
        $answer.Status | Should -Be 200
        $answer.Json.a | Should -Be 1
        $text = Get-RequestText
        $text | Should -Match '^POST /api/v1/migrate/mirrors HTTP/1\.0\r\n'
        $text | Should -Match "\r\nAuthorization: Bearer tnka_0123456789abcdefABCDEF\r\n"
        $text | Should -Match '\r\nContent-Type: application/json\r\nContent-Length: 10\r\n'
        $text | Should -Match '\r\n\r\n\{"x":true\}$'
    }

    It 'sends no session where none is wanted' {
        $server.answer = Get-TestAnswer
        $secret = [securestring]::new(); $secret.AppendChar('x')
        $script:TkConn.Session = $secret
        [void](Invoke-TkHttp -Method GET -Path '/api/v1/health' -NoSession)
        Get-RequestText | Should -Not -Match 'Authorization'
    }

    It 'refuses a path that is not the API''s' {
        { Invoke-TkHttp -Method GET -Path 'http://elsewhere/' } | Should -Throw '*not one the script sends*'
        { Invoke-TkHttp -Method GET -Path "/api/v1/x`r`nHost: y" } | Should -Throw '*not one the script sends*'
    }
}

Describe 'The answer' {
    BeforeEach { Use-TestConnection; $server.delayMs = 0 }

    It 'refuses an answer that is not JSON' {
        $server.answer = Get-TestAnswer -Body '<html>hi</html>' -Type 'text/html'
        { Invoke-TkHttp -Method GET -Path '/api/v1/health' -NoSession } | Should -Throw '*not JSON*'
    }

    It 'refuses malformed JSON, and JSON followed by text' {
        $server.answer = Get-TestAnswer -Body '{"a":'
        { Invoke-TkHttp -Method GET -Path '/api/v1/health' -NoSession } | Should -Throw '*JSON*'
        $server.answer = Get-TestAnswer -Body '{"a":1} {"b":2}'
        { Invoke-TkHttp -Method GET -Path '/api/v1/health' -NoSession } | Should -Throw '*follows the JSON*'
    }

    It 'follows no redirect' {
        $server.answer = Get-TestAnswer -Status 302 -Headers @('Location: https://elsewhere.example.test/')
        { Invoke-TkHttp -Method GET -Path '/api/v1/health' -NoSession } | Should -Throw '*redirect*'
    }

    It 'refuses a truncated answer' {
        $bytes = Get-TestAnswer -Body '{"a":"0123456789"}'
        $server.answer = $bytes[0..($bytes.Length - 5)]
        { Invoke-TkHttp -Method GET -Path '/api/v1/health' -NoSession } | Should -Throw '*truncated*'
    }

    It 'refuses an oversized answer' {
        $server.answer = Get-TestAnswer -Body ('{"a":"' + ('x' * (4MB + 70000)) + '"}') -NoLength
        { Invoke-TkHttp -Method GET -Path '/api/v1/health' -NoSession } | Should -Throw '*larger than 4 MiB*'
    }

    It 'prints a problem''s code and detail without control or format characters' {
        $server.answer = Get-TestAnswer -Status 422 -Type 'application/problem+json' -Body '{"code":"x.y\u001b[2K","detail":"bad\nline\r\u202eevil\u0007"}'
        $answer = Invoke-TkHttp -Method GET -Path '/api/v1/health' -NoSession
        $answer.Status | Should -Be 422
        $answer.Code | Should -Be 'x.y [2K'
        $answer.Detail | Should -Be 'bad line  evil'
        $answer.Detail | Should -Not -Match '\p{Cc}'
        $answer.Detail.Contains([string][char]0x202e) | Should -BeFalse
    }

    It 'names a refusal of the delegated session as such' {
        $server.answer = Get-TestAnswer -Status 403 -Type 'application/problem+json' -Body '{"code":"auth.delegation.refused","status":403,"detail":"outside the allow-list"}'
        { Invoke-Tenko -Method POST -Path '/dns/zones' -Body ([ordered]@{ name = 'corp.example.test' }) } | Should -Throw "*auth.delegation.refused*does not open POST /dns/zones to a takeover's session*"
        $server.answer = Get-TestAnswer -Status 403 -Type 'application/problem+json' -Body '{"code":"auth.delegation.refused","status":403,"detail":"outside the allow-list","params":{"reason":"unlisted"}}'
        { Invoke-Tenko -Method POST -Path '/dns/zones' -Body ([ordered]@{ name = 'corp.example.test' }) } | Should -Throw "*does not open POST /dns/zones to a takeover's session*"
    }

    It 'says that a step open only after a fresh approval needs a new sitting' {
        $server.answer = Get-TestAnswer -Status 403 -Type 'application/problem+json' -Body '{"code":"auth.delegation.refused","status":403,"detail":"a delegated session may not do this (condition)","params":{"reason":"condition"}}'
        { Invoke-Tenko -Method POST -Path '/migrate/mirrors' -Body ([ordered]@{ name = 'dhcp1' }) } | Should -Throw "*within five minutes of the sitting's approval: run the script again for a new approval*"
        $server.answer = Get-TestAnswer -Status 403 -Type 'application/problem+json' -Body '{"code":"auth.delegation.refused","status":403,"detail":"a delegated session may not do this (taken)","params":{"reason":"taken"}}'
        $failure = $null
        try { [void](Invoke-Tenko -Method POST -Path '/migrate/mirrors' -Body ([ordered]@{ name = 'dhcp1' })) } catch { $failure = $_.Exception.Message }
        $failure | Should -BeLike '*may not do this (taken)' -Because 'another reason adds no hint'
    }

    It 'reads the CA root as PEM only where asked' {
        $pem = "-----BEGIN CERTIFICATE-----`n$([Convert]::ToBase64String($ca.RawData))`n-----END CERTIFICATE-----`n"
        $server.answer = Get-TestAnswer -Body $pem -Type 'application/x-pem-file'
        (Invoke-TkHttp -Method GET -Path '/api/v1/system/ca-root' -Pem -NoSession).Text | Should -Be $pem
        { Invoke-TkHttp -Method GET -Path '/api/v1/system/ca-root' -NoSession } | Should -Throw '*not JSON*'
    }
}

Describe 'The TLS check' {
    BeforeEach { Use-TestConnection; $server.answer = Get-TestAnswer; $server.delayMs = 0 }

    It 'runs during the handshake and records the root it built' {
        [void](Invoke-TkHttp -Method GET -Path '/api/v1/health' -NoSession)
        $script:TkConn.LastTls.RootSha256 | Should -Be $caPin
    }

    It 'refuses a connection whose chain ends in another root than the pinned one' {
        Use-TestConnection -Pinned ('0' * 64)
        { Invoke-TkHttp -Method GET -Path '/api/v1/health' -NoSession } | Should -Throw '*TLS*'
    }

    It 'accepts a chain the server presents that ends in a self-signed authority' {
        $chain = Test-TkServerChain -Leaf $leaf -Presented @($ca) -Errors 'None' -Pinned ''
        $chain.Ok | Should -BeTrue
        $chain.RootSha256 | Should -Be $caPin
    }

    It 'refuses a partial chain' {
        $chain = Test-TkServerChain -Leaf $leaf -Presented @() -Errors 'None' -Pinned ''
        $chain.Ok | Should -BeFalse
        $chain.Failure | Should -Not -BeNullOrEmpty -Because 'Windows PowerShell may find a cached certificate of the same name, whose signature then fails'
    }

    It 'takes the root an interceptor''s chain ends in, never the real root it appends' {
        $chain = Test-TkServerChain -Leaf $otherLeaf -Presented @($otherCa, $ca) -Errors 'None' -Pinned ''
        $chain.Ok | Should -BeTrue
        $chain.RootSha256 | Should -Be (ConvertTo-TkHex (Get-TkSha256 $otherCa.RawData))
        $pinned = Test-TkServerChain -Leaf $otherLeaf -Presented @($otherCa, $ca) -Errors 'None' -Pinned $caPin
        $pinned.Ok | Should -BeFalse
        $pinned.Failure | Should -Match 'not the pinned one'
    }

    It 'refuses a leaf that does not match the host name, and a leaf that is its own root' {
        (Test-TkServerChain -Leaf $leaf -Presented @($ca) -Errors 'RemoteCertificateNameMismatch' -Pinned '').Failure | Should -Match 'host name'
        (Test-TkServerChain -Leaf $ca -Presented @($ca) -Errors 'None' -Pinned '').Failure | Should -Match 'leaf'
        (Test-TkServerChain -Leaf $null -Presented @() -Errors 'None' -Pinned '').Ok | Should -BeFalse
    }

    It 'builds the server''s whole chain in the handshake' -Skip:(-not $core) {
        # Runner: PowerShell 7 only, whose server side sends the chain (Windows PowerShell's
        # Schannel server sends the leaf alone).
        Use-TestConnection -Pinned $caPin
        (Invoke-TkHttp -Method GET -Path '/api/v1/health' -NoSession).Status | Should -Be 200
        $script:TkConn.LastTls.Ok | Should -BeTrue
    }
}

Describe 'The approval''s pin' {
    It 'refuses a collect that reaches another root than the approval request, and collects nothing' {
        Use-TestConnection
        $script:TkVersion = '0.0.0-test'
        $nonce = ConvertTo-TkBase64Url ([byte[]](1..32))
        $server.queue.Clear(); $server.certs.Clear()
        $server.queue.Enqueue((Get-TestAnswer -Status 201 -Body "{`"id`":`"0190d1c2-0000-7000-8000-00000000a001`",`"nonce`":`"$nonce`"}"))
        $server.queue.Enqueue((Get-TestAnswer -Body '{"secret":"tnka_0123456789abcdefABCDEF","delegation":"0190d1c2-0000-7000-8000-00000000d001"}'))
        # The approval request reaches Tenko's chain; the first collect an interceptor's.
        $server.certs.Enqueue(@{ Cert = $leaf; Chain = $(if ($core) { @($ca) } else { @() }) })
        $server.certs.Enqueue(@{ Cert = $otherLeaf; Chain = $(if ($core) { @($otherCa) } else { @() }) })
        $before = $server.requests
        $failure = $null
        try { [void](Request-TkApproval -Plan ([ordered]@{ domain = 'corp.example.test' }) -Domain 'corp.example.test' 6>$null) } catch { $failure = $_.Exception }
        $failure | Should -Not -BeNullOrEmpty
        $failure.Message | Should -Match 'another TLS root than the approval request'
        $failure.Data['tk.exit'] | Should -Be 4
        ($server.requests - $before) | Should -Be 1 -Because 'nothing was sent over the interceptor''s connection'
        $script:TkConn.Session | Should -BeNullOrEmpty
        $server.queue.Clear(); $server.certs.Clear()
    }
}

Describe 'The node''s address' {
    BeforeEach {
        $script:TkVersion = '0.0.0-test'
        $script:tried = @()
        Mock Get-TkHostAddress { @([System.Net.IPAddress]::Parse('2001:db8::53'), [System.Net.IPAddress]::Parse('192.0.2.53')) }
    }

    It 'is tried IPv4 first when the name resolves to both families' {
        Mock Invoke-TkHttp { $script:tried += [string]$script:TkConn.Address; @{ Status = 200; Json = @{ version = '0.0.0-test' } } }
        Connect-TkNode -Address 'tenko.corp.example.test'
        $script:tried | Should -Be @('192.0.2.53')
    }

    It 'falls back to the next address only when one takes no connection' {
        Mock Invoke-TkHttp { $script:tried += [string]$script:TkConn.Address; if ($script:tried.Count -eq 1) { throw 'Tenko at tenko.corp.example.test:8443 did not accept a connection within 30 s' }; @{ Status = 200; Json = @{ version = '0.0.0-test' } } }
        Connect-TkNode -Address 'tenko.corp.example.test' 3>$null
        $script:tried | Should -Be @('192.0.2.53', '2001:db8::53')
        $script:tried = @()
        Mock Invoke-TkHttp { $script:tried += [string]$script:TkConn.Address; throw 'TLS to tenko.corp.example.test failed: the chain ends in another root' }
        { Connect-TkNode -Address 'tenko.corp.example.test' } | Should -Throw '*TLS to*'
        $script:tried | Should -Be @('192.0.2.53') -Because 'a TLS refusal is no reason to try another address'
    }

    It 'falls back to the next address when one answers nothing within the time cap' {
        Mock Invoke-TkHttp { $script:tried += [string]$script:TkConn.Address; if ($script:tried.Count -eq 1) { $late = [System.Exception]::new("Tenko's answer took longer than 30 s"); $late.Data['tk.timeout'] = $true; throw $late }; @{ Status = 200; Json = @{ version = '0.0.0-test' } } }
        Connect-TkNode -Address 'tenko.corp.example.test' 3>$null
        $script:tried | Should -Be @('192.0.2.53', '2001:db8::53')
    }

    It 'counts the node unreachable when it takes no connection, answers nothing in time or does not resolve' {
        Mock Invoke-TkHttp { throw 'Tenko at tenko.corp.example.test:8443 did not accept a connection within 30 s' }
        Test-TkReachable 'tenko.corp.example.test' 3>$null | Should -BeFalse
        Mock Invoke-TkHttp { $late = [System.Exception]::new("Tenko's answer took longer than 30 s"); $late.Data['tk.timeout'] = $true; throw $late }
        Test-TkReachable 'tenko.corp.example.test' 3>$null | Should -BeFalse
        Mock Get-TkHostAddress { @() }
        Test-TkReachable 'tenko.corp.example.test' | Should -BeFalse
    }

    It 'does not count a node that answers with another version unreachable, and refuses with exit 1 naming both versions' {
        Mock Invoke-TkHttp { @{ Status = 200; Json = @{ version = '9.9.9' } } }
        $failure = $null
        try { [void](Test-TkReachable 'tenko.corp.example.test') } catch { $failure = $_.Exception }
        $failure.Data['tk.exit'] | Should -Be 1
        $failure.Message | Should -Match 'runs version 9\.9\.9; this script is version 0\.0\.0-test: take the script of the node''s own release'
    }
}

Describe 'A refused collect' {
    It 'says plainly that the approval was denied or withdrawn, retries nothing, and offers a new approval' {
        Use-TestConnection
        $script:TkVersion = '0.0.0-test'
        $nonce = ConvertTo-TkBase64Url ([byte[]](1..32))
        $server.queue.Clear()
        $server.queue.Enqueue((Get-TestAnswer -Status 201 -Body "{`"id`":`"0190d1c2-0000-7000-8000-00000000a001`",`"nonce`":`"$nonce`"}"))
        $server.queue.Enqueue((Get-TestAnswer -Status 403 -Type 'application/problem+json' -Body '{"code":"auth.approval.denied","status":403,"detail":"the approver signed out"}'))
        $script:offers = 0
        Mock Read-TkAnswer { $script:offers++; 'n' }
        $before = $server.requests
        $failure = $null
        try { [void](Request-TkApproval -Plan ([ordered]@{ domain = 'corp.example.test' }) -Domain 'corp.example.test' 6>$null) } catch { $failure = $_.Exception }
        $failure.Message | Should -Match 'denied or withdrawn in Tenko''s UI, or the administrator who gave it signed out everywhere, was disabled or lost the administrator role; nothing was collected: run the script again for a new approval'
        $failure.Data['tk.exit'] | Should -Be 1
        ($server.requests - $before) | Should -Be 2 -Because 'one request and one collect, no retry'
        $script:offers | Should -Be 1
        $server.queue.Clear()
    }

    It 'names the approver''s lost right plainly when Tenko answers that the approver may no longer administer' {
        Use-TestConnection
        $script:TkVersion = '0.0.0-test'
        $nonce = ConvertTo-TkBase64Url ([byte[]](1..32))
        $server.queue.Clear()
        $server.queue.Enqueue((Get-TestAnswer -Status 201 -Body "{`"id`":`"0190d1c2-0000-7000-8000-00000000a001`",`"nonce`":`"$nonce`"}"))
        $server.queue.Enqueue((Get-TestAnswer -Status 401 -Type 'application/problem+json' -Body '{"code":"auth.unauthenticated","status":401,"detail":"the approver may no longer administer"}'))
        Mock Read-TkAnswer { 'n' }
        $failure = $null
        try { [void](Request-TkApproval -Plan ([ordered]@{ domain = 'corp.example.test' }) -Domain 'corp.example.test' 6>$null) } catch { $failure = $_.Exception }
        $failure.Message | Should -Match 'signed out everywhere, was disabled or lost the administrator role'
        $server.queue.Clear()
    }
}

Describe 'An older node' {
    # A server that presents its leaf alone, as Tenko's API listener did before it presented
    # its root: refused on both editions, by the real check, with a sentence that says why.
    BeforeAll {
        # An authority of its own: the main server's passes through the user's intermediate
        # store, where the client's chain engine would find it.
        $oldCa = Get-TestCertificate -Subject 'Older CA' -Ca
        $old = Open-TestTlsServer -Certificate (Get-TestCertificate -Subject 'localhost' -Issuer $oldCa -Names 'localhost' -Addresses '127.0.0.1')
        $old.answer = Get-TestAnswer
    }
    AfterAll {
        Close-TestTlsServer $old
    }

    It 'is refused, naming the root it did not present' {
        Use-TestConnection
        $script:TkConn.Port = $old.port
        { Invoke-TkHttp -Method GET -Path '/api/v1/health' -NoSession } | Should -Throw '*presented its leaf certificate alone, without the root*older node*'
    }
}

Describe 'The presented certificates' {
    It 'are never completed from the platform''s chain on Windows PowerShell: an empty extra store is refused' -Skip:$core {
        # Runner: Windows PowerShell 5.1 (PowerShell 7 hands the chain over that way by design).
        $chain = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
        try {
            $chain.ChainPolicy.ExtraStore.Add($ca) | Out-Null
            [void]$chain.Build($leaf)
            $chain.ChainPolicy.ExtraStore.Clear()
            $chain.ChainElements.Count | Should -BeGreaterThan 1 -Because 'the platform completed the chain'
            (Get-TkTlsCallback).Invoke($null, $leaf, $chain, [System.Net.Security.SslPolicyErrors]::RemoteCertificateChainErrors) | Should -BeFalse
            $script:TkConn.LastTls.Failure | Should -Match 'an empty extra store'
        } finally { $chain.Dispose() }
    }
}

Describe 'The chain build' {
    It 'fetches no issuer from a URL the leaf names, on PowerShell 7 in the handshake and in the script''s own build' {
        # Read from the file: on 5.1 the suite replaces Test-TkServerChain by a mock.
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path (Split-Path -Parent $PSScriptRoot) 'Tenko-Takeover.ps1'), [ref]$tokens, [ref]$errors)
        $functions = @{}
        foreach ($node in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) { $functions[$node.Name] = $node.Extent.Text }
        $functions['Invoke-TkHttp'] | Should -Match 'CertificateChainPolicy\.DisableCertificateDownloads = \$true'
        $functions['Test-TkServerChain'] | Should -Match 'ChainPolicy\.DisableCertificateDownloads = \$true'
    }

    It 'stays outside the approval''s answer clock, which starts before the request''s write' {
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path (Split-Path -Parent $PSScriptRoot) 'Tenko-Takeover.ps1'), [ref]$tokens, [ref]$errors)
        $text = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-TkHttp' }, $true).Extent.Text
        $start = $text.IndexOf('$clock = [System.Diagnostics.Stopwatch]::StartNew()')
        $start | Should -BeGreaterThan -1
        $start | Should -BeLessThan $text.IndexOf('$ssl.Write(')
    }
}

Describe 'The approval''s answer clock' {
    # The bound counts from the request's write to the answer read: the key leaves the process
    # only in the request, so a slow certificate check before it gives an interceptor nothing.
    BeforeEach {
        Use-TestConnection
        $script:TkVersion = '0.0.0-test'
        $script:TkApprovalAnswerMs = 1000
        $server.delayMs = 0
        $server.queue.Clear()
        $nonce = ConvertTo-TkBase64Url ([byte[]](1..32))
        $server.queue.Enqueue((Get-TestAnswer -Status 201 -Body "{`"id`":`"0190d1c2-0000-7000-8000-00000000a001`",`"nonce`":`"$nonce`"}"))
        $server.queue.Enqueue((Get-TestAnswer -Body '{"secret":"tnka_0123456789abcdefABCDEF","delegation":"0190d1c2-0000-7000-8000-00000000d001"}'))
        $codeShown = '(?m)^    [0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}$'
    }
    AfterEach {
        $script:TkApprovalAnswerMs = 5000
        $server.delayMs = 0
        $server.queue.Clear()
        $script:TkConn.Session = $null
    }

    It 'lets the approval go on and show its code when the certificate check takes longer than the bound and the answer comes at once' {
        Mock Test-TkServerChain -ParameterFilter { $true } {
            Start-Sleep -Milliseconds 1500
            @{ Ok = ($Pinned -eq '' -or $Pinned -eq $caPin); RootSha256 = $caPin; Failure = 'the chain ends in another root than the pinned one'; MachineTrusted = $false }
        }
        $out = @(Request-TkApproval -Plan ([ordered]@{ domain = 'corp.example.test' }) -Domain 'corp.example.test' 6>&1)
        $out[-1] | Should -Be '0190d1c2-0000-7000-8000-00000000d001'
        ($out -join "`n") | Should -Match $codeShown
        $script:TkConn.Pinned | Should -Be $caPin
    }

    It 'stops with exit 4 and the measured time when the answer comes later than the bound after the request; nothing is pinned, no code is shown' {
        $server.delayMs = 1500
        $before = $server.requests
        $failure = $null
        $out = @()
        try { $out = @(Request-TkApproval -Plan ([ordered]@{ domain = 'corp.example.test' }) -Domain 'corp.example.test' 6>&1) } catch { $failure = $_.Exception }
        $failure.Data['tk.exit'] | Should -Be 4
        $failure.Message -match "^Tenko's answer to the approval request came after (\d+) ms, more than 1000 ms; start again$" | Should -BeTrue -Because $failure.Message
        [int]$Matches[1] | Should -BeGreaterThan 1000
        $script:TkConn.Pinned | Should -Be ''
        ($out -join "`n") | Should -Not -Match $codeShown
        ($server.requests - $before) | Should -Be 1 -Because 'no collect was sent'
    }

    It 'stops with exit 4 and shows no code when the answer''s time is <case>' -ForEach @(
        @{ case = 'missing'; time = @{} }
        @{ case = 'not a number'; time = @{ AnswerMs = '12' } }
    ) {
        $script:TkConn.LastTls = @{ Ok = $true; RootSha256 = $caPin; Failure = ''; MachineTrusted = $false }
        $nonce = ConvertTo-TkBase64Url ([byte[]](1..32))
        $script:answered = @{ Status = 201; Json = @{ id = '0190d1c2-0000-7000-8000-00000000a001'; nonce = $nonce }; Text = ''; Code = ''; Detail = '' } + $time
        Mock Invoke-TkHttp { $script:answered }
        Mock Read-TkAnswer { 'n' }
        $failure = $null
        $out = @()
        try { $out = @(Request-TkApproval -Plan ([ordered]@{ domain = 'corp.example.test' }) -Domain 'corp.example.test' 6>&1) } catch { $failure = $_.Exception }
        $failure.Data['tk.exit'] | Should -Be 4
        ($out -join "`n") | Should -Not -Match $codeShown
        $script:TkConn.Pinned | Should -Be ''
    }

    It 'is one more field of every answer, which keeps the fields it had' {
        $server.queue.Clear()
        $server.delayMs = 300
        $server.answer = Get-TestAnswer -Body '{"version":"0.0.0-test"}'
        $answer = Invoke-TkHttp -Method GET -Path '/api/v1/health' -NoSession
        @($answer.Keys | Sort-Object) | Should -Be @('AnswerMs', 'Code', 'Detail', 'Json', 'Status', 'Text')
        $answer.Status | Should -Be 200
        $answer.Json.version | Should -Be '0.0.0-test'
        $answer.AnswerMs | Should -BeOfType [long]
        $answer.AnswerMs | Should -BeGreaterOrEqual 250
    }
}

Describe 'A slow answer' {
    # Last, since the server keeps sleeping after the client gave up.
    It 'is read when the call names a longer cap than one request''s' {
        Use-TestConnection
        $script:TkHttpTimeoutMs = 1000
        $server.delayMs = 3000
        $server.answer = Get-TestAnswer
        (Invoke-TkHttp -Method GET -Path '/api/v1/health' -NoSession -TimeoutMs 10000).Status | Should -Be 200
        $server.delayMs = 0
        $script:TkHttpTimeoutMs = 30000
    }

    It 'is refused after the time cap, marked as no answer' {
        Use-TestConnection
        $script:TkHttpTimeoutMs = 10000
        $server.delayMs = 14000
        $server.answer = Get-TestAnswer
        $failure = $null
        try { [void](Invoke-TkHttp -Method GET -Path '/api/v1/health' -NoSession) } catch { $failure = $_.Exception }
        $failure.Message | Should -BeLike "Tenko's answer took longer than 10 s*"
        $failure.Data['tk.timeout'] | Should -BeTrue
        $server.delayMs = 0
        $script:TkHttpTimeoutMs = 30000
    }
}
