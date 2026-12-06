# psguard

Know what a PowerShell script will do **before** you run it.

`psguard` parses a script with the real PowerShell parser and classifies it:

| verdict | meaning | exit |
| ------- | ------- | ---- |
| `readonly` | reads or formats data only | 0 |
| `mutating` | writes files, keys, services, config | 3 |
| `dangerous` | destructive, executes hidden code, weakens security | 4 |
| `invalid` | PowerShell cannot parse it | 2 |

```console
$ psguard check "Get-Process | Select-Object -First 3"
{
  "verdict": "readonly",
  "exitCode": 0,
  "findings": [
    { "severity": "readonly", "command": "Get-Process", "reason": "The get-* verb only reads or formats data." },
    { "severity": "readonly", "command": "Select-Object -First 3", "reason": "The select-* verb only reads or formats data." }
  ]
}
```

## Why not grep?

Because the dangerous word is often **data**, not code:

```powershell
$note = @'
Remove-Item -Recurse -Force C:\Windows
'@
Write-Output $note
```

A grep sees `Remove-Item`. The PowerShell parser sees one `Write-Output`
command and a here-string. `psguard` reports `readonly`, because that is what
running the script actually does. The same applies to comments, quoted strings
and escaped text.

`psguard` also flags what a regex usually misses: `-EncodedCommand`,
`Invoke-Expression`/`iex` (including the `iwr ... | iex` download cradle),
execution-policy bypass, Defender exclusions, file redirection, and recursive
deletes aimed at drive roots, `C:\Windows`, `C:\Users`, Program Files or your
profile.

## Install

```bash
npm install -g @technothatch/psguard
```

Windows 10/11, Node 20+.

## CLI

```console
psguard check "Get-Date"                        # inline script
psguard check --file .\build.ps1                # a file
psguard check --stdin < deploy.ps1              # pipe it
```

JSON is the default output. Exit codes make it a gate:

```powershell
psguard check --file .\script.ps1
if ($LASTEXITCODE -ge 3) { throw "review this script first" }
```

Unknown commands are reported as `mutating` with the reason "unrecognized
command; assume it can change state until reviewed" — never silently trusted.

## MCP server

```jsonc
{
  "mcpServers": {
    "psguard": { "command": "npx", "args": ["-y", "@technothatch/psguard"] }
  }
}
```

Tools: `check_script` and `check_file`.

Agents that can run PowerShell should call `check_script` first and stop on
`dangerous` or `invalid`, or ask the user to confirm `mutating`.

## Limits

- Classification is by command verb and known dangerous commands, plus script
  patterns. It is a strong review aid, not a sandbox.
- `Invoke-WebRequest` is treated as `mutating` because it can write files; it is
  not flagged as dangerous unless it feeds `iex` or downloads code.
- Custom functions and modules are unknown; they are treated as `mutating`.
- A script can generate code at runtime (`& $name`, dot-sourcing). Those are
  treated as `mutating` at best; `iex` is dangerous.

## Development

```bash
npm install
npm run build
npm test
npm run test:e2e
```

## License

MIT
