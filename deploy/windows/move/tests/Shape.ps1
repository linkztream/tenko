# The shape of the proven steps, as digests: what fixtures\steps.json holds, and what Shape.Tests.ps1 compares the script with.
# A function and a statement are compared by their tokens, so a comment or a line end changes nothing. The end of the file, from
# "# ---- which way", is compared as text.
$global:whichWay = '# ---- which way'
function global:Get-Digest($text) { $h = [Security.Cryptography.SHA256]::Create(); try { [BitConverter]::ToString($h.ComputeHash([Text.Encoding]::UTF8.GetBytes($text))).Replace('-', '').ToLower() } finally { $h.Dispose() } }
function global:Get-Tokens($text) {
  $t = $null; $e = $null; $null = [Management.Automation.Language.Parser]::ParseInput($text, [ref]$t, [ref]$e); $last = ''
  @(foreach ($x in $t) { $s = $(if ("$($x.Kind)" -eq 'NewLine') { "`n" } elseif ("$($x.Kind)" -in 'Comment', 'EndOfInput', 'LineContinuation') { continue } else { $x.Text }); if ($s -ne "`n" -or $last -ne "`n") { $s }; $last = $s }) -join ' '
}
function global:Get-Shape($file) {
  $text = [IO.File]::ReadAllText($file).Replace("`r`n", "`n"); $t = $null; $e = $null; $ast = [Management.Automation.Language.Parser]::ParseInput($text, [ref]$t, [ref]$e)
  if ($e) { throw "$file does not parse: $($e[0].Message), line $($e[0].Extent.StartLineNumber)" }
  $cut = $text.IndexOf("$whichWay`n"); if ($cut -lt 0 -or $text.IndexOf("$whichWay`n", $cut + 1) -ge 0) { throw "$file has not one line '$whichWay'" }
  $before = @($ast.EndBlock.Statements | Where-Object { $_.Extent.StartOffset -lt $cut }); $fn = [ordered]@{}
  foreach ($f in $before | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] }) { if ($fn.Contains($f.Name)) { throw "$file has two functions $($f.Name)" }; $fn[$f.Name] = Get-Digest (Get-Tokens $f.Extent.Text) }
  [pscustomobject]@{
    param = Get-Digest ((Get-Tokens $ast.ParamBlock.Extent.Text) -replace '\[ Parameter \( Mandatory \) \]', '[ Parameter ( ) ]')      # the word leaves, never the attribute: without it a misspelled parameter is taken in silence
    mandatory = @($ast.ParamBlock.Parameters | Where-Object { $_.Extent.Text -match 'Mandatory' } | ForEach-Object { $_.Name.VariablePath.UserPath })
    statements = @($before | Where-Object { $_ -isnot [Management.Automation.Language.FunctionDefinitionAst] } | ForEach-Object { Get-Digest (Get-Tokens $_.Extent.Text) })
    functions = $fn; end = Get-Digest $text.Substring($cut).TrimEnd("`n") }
}
