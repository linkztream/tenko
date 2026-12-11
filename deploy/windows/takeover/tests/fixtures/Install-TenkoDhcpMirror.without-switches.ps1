# An installer from before the scripted install: the contract's parameters without
# -ComputerName and -SkipDryRun, which phase 2 must refuse before any change. Never run.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'the parameter block is the contract; nothing runs')]
[CmdletBinding()]
param(
    [string]$Url,
    [string]$MirrorId,
    [string]$Fingerprint,
    [string]$Account,
    [pscredential]$Credential,
    [securestring]$Token,
    [string]$TaskName,
    [string]$DataDir,
    [switch]$Remove
)

throw 'a contract fixture; it is never run'
