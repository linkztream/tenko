# Shared by the suites: stubs of the DhcpServer cmdlets the exporter calls, and mocks that
# answer them with the recorded output of one fixture set (one file per cmdlet and level, as
# ConvertTo-Json wrote it; see README.md, "Running the tests"). A cmdlet without a file
# returns no object at all, as the real cmdlets do. The stubs declare the cmdlets'
# parameters and use none, hence the suppression; they are advanced functions, as the CDXML
# cmdlets are, so that the error action the exporter sets for them reaches the mocks.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'stubs of the DhcpServer cmdlets')]
param()

# The fixture set the mocks read, under tests/: `fixtures` (corp.example.test) or
# `fixtures/lab-dc1` (the records of a Windows Server 2025 lab server).
$script:FixtureSet = 'fixtures'

function Read-Fixture {
    param([string]$Name)
    $path = Join-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath $script:FixtureSet) -ChildPath "$Name.json"
    if (-not (Test-Path -LiteralPath $path)) { return }
    $json = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
    return @($json)
}

# The stubs carry the parameters the exporter passes, so that Mock can bind them;
# -ComputerName reaches them through the default parameter values of a read over RPC.
function Get-DhcpServerv4Scope { [CmdletBinding()] param([string]$ScopeId, [string]$ComputerName) }
function Get-DhcpServerv4ExclusionRange { [CmdletBinding()] param([string]$ScopeId, [string]$ComputerName) }
function Get-DhcpServerv4Reservation { [CmdletBinding()] param([string]$ScopeId, [string]$ComputerName) }
function Get-DhcpServerv4OptionValue { [CmdletBinding()] param([string]$ScopeId, [string]$ReservedIP, [switch]$All, [string]$ComputerName) }
function Get-DhcpServerv4OptionDefinition { [CmdletBinding()] param([switch]$All, [string]$ComputerName) }
function Get-DhcpServerv4Class { [CmdletBinding()] param([string]$ComputerName) }
function Get-DhcpServerv4DnsSetting { [CmdletBinding()] param([string]$ScopeId, [string]$ComputerName) }
function Get-DhcpServerv4Lease { [CmdletBinding()] param([string]$ScopeId, [switch]$AllLeases, [string]$ComputerName) }
function Get-DhcpServerv4Policy { [CmdletBinding()] param([string]$ScopeId, [string]$ComputerName) }
function Get-DhcpServerv4FilterList { [CmdletBinding()] param([string]$ComputerName) }
function Get-DhcpServerv4Filter { [CmdletBinding()] param([string]$ComputerName) }
function Get-DhcpServerv4Superscope { [CmdletBinding()] param([string]$ComputerName) }
function Get-DhcpServerv4Failover { [CmdletBinding()] param([string]$ComputerName) }
function Get-DhcpServerv4Binding { [CmdletBinding()] param([string]$ComputerName) }

function Install-DhcpServerMock {
    param([string]$Set = 'fixtures')
    $script:FixtureSet = $Set
    Mock Get-DhcpServerv4Scope { Read-Fixture 'Get-DhcpServerv4Scope' }
    Mock Get-DhcpServerv4ExclusionRange { Read-Fixture 'Get-DhcpServerv4ExclusionRange' }
    Mock Get-DhcpServerv4Reservation { Read-Fixture 'Get-DhcpServerv4Reservation' }
    Mock Get-DhcpServerv4OptionValue {
        if ($ReservedIP) { Read-Fixture "Get-DhcpServerv4OptionValue-ReservedIP-$ReservedIP" }
        elseif ($ScopeId) { Read-Fixture "Get-DhcpServerv4OptionValue-ScopeId-$ScopeId" }
        else { Read-Fixture 'Get-DhcpServerv4OptionValue' }
    }
    Mock Get-DhcpServerv4OptionDefinition { Read-Fixture 'Get-DhcpServerv4OptionDefinition' }
    Mock Get-DhcpServerv4Class { Read-Fixture 'Get-DhcpServerv4Class' }
    Mock Get-DhcpServerv4DnsSetting { Read-Fixture "Get-DhcpServerv4DnsSetting-ScopeId-$ScopeId" }
    # The recordings hold what the read with -AllLeases returns, expired leases among them.
    Mock Get-DhcpServerv4Lease {
        if (-not $AllLeases) { throw 'Get-DhcpServerv4Lease is read with -AllLeases' }
        Read-Fixture "Get-DhcpServerv4Lease-ScopeId-$ScopeId"
    }
    Mock Get-DhcpServerv4Policy {
        if ($ScopeId) { Read-Fixture "Get-DhcpServerv4Policy-ScopeId-$ScopeId" } else { Read-Fixture 'Get-DhcpServerv4Policy' }
    }
    Mock Get-DhcpServerv4FilterList { Read-Fixture 'Get-DhcpServerv4FilterList' }
    Mock Get-DhcpServerv4Filter { Read-Fixture 'Get-DhcpServerv4Filter' }
    Mock Get-DhcpServerv4Superscope { Read-Fixture 'Get-DhcpServerv4Superscope' }
    Mock Get-DhcpServerv4Failover { Read-Fixture 'Get-DhcpServerv4Failover' }
    # A set without a recording of the bindings (lab-dc1 was recorded before the exporter
    # read them) says nothing of them: the read fails, so the snapshot carries them as not
    # read, never as a server without bindings.
    Mock Get-DhcpServerv4Binding {
        $rows = Read-Fixture 'Get-DhcpServerv4Binding'
        if ($null -eq $rows) { Write-Error -Category ObjectNotFound -Message 'no recording of the bindings' }
        $rows
    }
}
