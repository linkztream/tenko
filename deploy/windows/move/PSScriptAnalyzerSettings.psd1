@{
    # PSScriptAnalyzer rules for Move-Dhcp.ps1 and build/New-MoveNotes.ps1: every default rule
    # of the severities Error and Warning, but these. The steps of Move-Dhcp.ps1 are kept as they
    # were measured, so a rule about style does not change them.
    Severity     = @('Error', 'Warning')
    ExcludeRules = @(
        # A guide talks to a person at a console.
        'PSAvoidUsingWriteHost',
        # The switch -Go is what a step of this file has for "really do it".
        'PSUseShouldProcessForStateChangingFunctions',
        # The functions are the file's own and exported to nobody.
        'PSUseApprovedVerbs', 'PSUseSingularNouns',
        # Two places where a file that cannot be read is told about a few lines later.
        'PSAvoidUsingEmptyCatchBlock'
    )
}
