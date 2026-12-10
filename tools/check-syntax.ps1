$ErrorActionPreference = 'Stop'
$path = (Resolve-Path 'run.ps1').Path
$tokens = $null
$errors = $null
[System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors) | Out-Null
if ($errors -and $errors.Count -gt 0) {
    foreach ($e in $errors) { Write-Output ("PARSE ERROR: " + $e.Message + " @line " + $e.Extent.StartLineNumber) }
    exit 1
}
Write-Output "syntax OK"
