/**
 * PowerShell shim: parse a script with the real PowerShell parser and return
 * the AST facts (commands + arguments, parse errors, whether a here-string was
 * present). Classification lives in TypeScript so it is unit-testable.
 */
export const PSGUARD_PS = String.raw`
param(
  [Parameter(Mandatory = $true)]
  [string]$Path
)

$ErrorActionPreference = "Stop"

try {
  $text = [System.IO.File]::ReadAllText($Path)

  $tokens = $null
  $errors = $null
  $ast = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$tokens, [ref]$errors)

  $commands = New-Object System.Collections.ArrayList
  $found = $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true)

  foreach ($node in $found) {
    $elements = New-Object System.Collections.ArrayList
    foreach ($element in $node.CommandElements) {
      [void]$elements.Add($element.Extent.Text)
    }

    $argTexts = New-Object System.Collections.ArrayList
    if ($elements.Count -gt 1) {
      foreach ($index in (1..($elements.Count - 1))) {
        [void]$argTexts.Add([string]$elements[$index])
      }
    }

    $name = $null
    try { $name = $node.GetCommandName() } catch { $name = $null }

    [void]$commands.Add([pscustomobject]@{
      name = $name
      text = $node.Extent.Text
      elements = @($elements)
      args = @($argTexts)
      invocation = $node.InvocationOperator.ToString()
    })
  }

  $parseErrors = New-Object System.Collections.ArrayList
  foreach ($parseError in $errors) {
    [void]$parseErrors.Add([pscustomobject]@{
      message = $parseError.Message
      text = $parseError.Extent.Text
      line = $parseError.Extent.StartLineNumber
    })
  }

  $hereStringNodes = $ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.StringConstantExpressionAst] -and
      $node.StringConstantType.ToString() -like "*HereString*"
  }, $true)
  $hereStrings = @($hereStringNodes).Count
  $redirections = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FileRedirectionAst] }, $true)).Count

  [pscustomobject]@{
    commands = @($commands)
    parseErrors = @($parseErrors)
    hereStrings = $hereStrings
    redirections = $redirections
  } | ConvertTo-Json -Depth 10 -Compress

  exit 0
} catch {
  [pscustomobject]@{ error = $_.Exception.Message } | ConvertTo-Json -Compress
  exit 1
}
`;
