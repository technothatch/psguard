import { spawn } from "node:child_process";
import { mkdtemp, writeFile, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { PSGUARD_PS } from "./native.js";

export type Risk = "readonly" | "mutating" | "dangerous" | "invalid";

export interface ParsedCommand {
  name: string | null;
  text: string;
  elements: string[];
  args: string[];
  invocation: string;
}

export interface ParseError {
  message: string;
  text: string;
  line: number;
}

export interface ParseResult {
  commands: ParsedCommand[];
  parseErrors: ParseError[];
  hereStrings: number;
  redirections: number;
}

export interface Finding {
  severity: Risk;
  command: string;
  reason: string;
}

export interface CheckResult {
  verdict: Risk;
  exitCode: number;
  source: string;
  findings: Finding[];
  commands: ParsedCommand[];
  parseErrors: ParseError[];
  hereStrings: number;
  redirections: number;
}

const TIMEOUT_MS = 20_000;

const READONLY_VERBS = new Set([
  "get",
  "test",
  "resolve",
  "select",
  "where",
  "sort",
  "measure",
  "compare",
  "format",
  "convertto",
  "convertfrom",
  "join",
  "split",
  "group",
  "tee", // streams; the file half is caught by -FilePath rules below
  "write",
  "out-string",
  "start-sleep",
  "wait",
  "read",
  "show",
]);

const MUTATING_VERBS = new Set([
  "set",
  "new",
  "remove",
  "add",
  "clear",
  "copy",
  "move",
  "rename",
  "start",
  "stop",
  "restart",
  "install",
  "uninstall",
  "enable",
  "disable",
  "register",
  "unregister",
  "update",
  "import",
  "export",
  "publish",
  "save",
  "backup",
  "restore",
  "mount",
  "dismount",
  "grant",
  "revoke",
  "block",
  "unblock",
  "suspend",
  "resume",
  "reset",
  "initialize",
  "compress",
  "expand",
  "optimize",
  "repair",
  "sync",
  "lock",
  "unlock",
  "out", // Out-File / Out-Null etc.
  "send",
  "receive",
  "submit",
  "merge",
  "push",
  "pop",
  "kill",
  "terminate",
]);

const DANGEROUS_COMMANDS = new Set([
  "invoke-expression",
  "iex",
  "invoke-command",
  "invoke-wmimethod",
  "invoke-cimmethod",
  "start-process",
  "start-job",
  "saps",
  "format-volume",
  "clear-disk",
  "initialize-disk",
  "remove-partition",
  "new-partition",
  "resize-partition",
  "set-disk",
  "vssadmin",
  "bcdedit",
  "diskpart",
  "cipher",
  "wevtutil",
  "shutdown",
  "logoff",
  "stop-computer",
  "restart-computer",
  "set-mppreference",
  "add-mppreference",
  "remove-mppreference",
  "set-executionpolicy",
  "disable-windowsoptionalfeature",
  "set-netfirewallprofile",
  "netsh",
  "reg",
  "sc",
  "schtasks",
  "taskkill",
  "takeown",
  "icacls",
]);

const DANGEROUS_EXECUTABLES = new Set([
  "powershell",
  "powershell.exe",
  "pwsh",
  "pwsh.exe",
  "cmd",
  "cmd.exe",
  "wsl",
  "wsl.exe",
  "bash",
  "bash.exe",
  "sh",
  "python",
  "python.exe",
  "node",
  "node.exe",
]);

const SENSITIVE_PATHS = [
  /^\/$/,
  /^[a-z]:\\?$/i,
  /^[a-z]:\\windows(\\|$)/i,
  /^[a-z]:\\users(\\|$)/i,
  /^[a-z]:\\program files/i,
  /^[a-z]:\\programdata(\\|$)/i,
  /^\$env:(systemroot|windir|programfiles|userprofile|appdata)/i,
  /^~(\/|$)/,
];

/** Strip a module prefix: `Microsoft.PowerShell.Management\Remove-Item`. */
export function commandName(raw: string | null): string {
  if (!raw) return "";
  const withoutModule = raw.includes("\\") ? raw.slice(raw.lastIndexOf("\\") + 1) : raw;
  return withoutModule.trim().toLowerCase();
}

function verb(name: string): string {
  const dash = name.indexOf("-");
  return dash === -1 ? name : name.slice(0, dash);
}

function isSensitivePath(value: string): boolean {
  const cleaned = value.trim().replace(/^["']|["']$/g, "");
  return SENSITIVE_PATHS.some((pattern) => pattern.test(cleaned));
}

function joinedArgs(command: ParsedCommand): string {
  return command.args.join(" ");
}

function removeItemFindings(command: ParsedCommand, name: string): Finding[] {
  if (name !== "remove-item" && name !== "rm" && name !== "del" && name !== "erase" && name !== "rd") {
    return [];
  }
  const args = joinedArgs(command);
  const recursive = /\s-(recurse|r)\b/i.test(` ${args}`);
  const force = /\s-(force|fo)\b/i.test(` ${args}`);
  const sensitive = command.args.some((arg) => isSensitivePath(arg));
  if (recursive && sensitive) {
    return [
      {
        severity: "dangerous",
        command: command.text,
        reason: "Recursive delete of a sensitive path (drive root, Windows, Users, Program Files, profile).",
      },
    ];
  }
  if (recursive && force) {
    return [
      {
        severity: "dangerous",
        command: command.text,
        reason: "Recursive forced delete; confirm the target is not needed.",
      },
    ];
  }
  return [
    {
      severity: "mutating",
      command: command.text,
      reason: recursive ? "Recursive delete." : "Deletes files or registry keys.",
    },
  ];
}

const PATTERNS: Array<{ re: RegExp; severity: Risk; reason: string }> = [
  {
    re: /\b(iex|invoke-expression)\b/i,
    severity: "dangerous",
    reason: "Evaluates a string as code (Invoke-Expression / iex).",
  },
  {
    re: /\|\s*(iex|invoke-expression)\b/i,
    severity: "dangerous",
    reason: "Pipes content into Invoke-Expression, the classic download-and-run pattern.",
  },
  {
    re: /-encodedcommand\b/i,
    severity: "dangerous",
    reason: "Base64 encoded command hides what will run.",
  },
  {
    re: /\b(downloadstring|downloadfile|downloaddata)\b/i,
    severity: "dangerous",
    reason: "Downloads remote content; combined with execution this is a download cradle.",
  },
  {
    re: /\bfrombase64string\b/i,
    severity: "mutating",
    reason: "Decodes base64 content; inspect what it produces.",
  },
  {
    re: /set-executionpolicy\s+(-executionpolicy\s+)?(bypass|unrestricted)/i,
    severity: "dangerous",
    reason: "Weakens PowerShell script execution policy.",
  },
  {
    re: /\b(add|set)-mppreference\b[^|;]*-exclusion/i,
    severity: "dangerous",
    reason: "Adds a Defender exclusion, which can hide malicious files.",
  },
];

/** Classify parsed PowerShell facts with no I/O. */
export function classify(parsed: ParseResult, source = "script"): CheckResult {
  const findings: Finding[] = [];

  if (parsed.parseErrors.length > 0) {
    findings.push({
      severity: "invalid",
      command: source,
      reason: `PowerShell cannot parse this: ${parsed.parseErrors[0].message}`,
    });
  }

  for (const command of parsed.commands) {
    const name = commandName(command.name);
    if (!name) continue;

    const patterns = PATTERNS.filter((pattern) => pattern.re.test(command.text));
    for (const pattern of patterns) {
      findings.push({ severity: pattern.severity, command: command.text, reason: pattern.reason });
    }

    if (DANGEROUS_EXECUTABLES.has(name)) {
      findings.push({
        severity: "dangerous",
        command: command.text,
        reason: "Launches another shell or interpreter, so the real payload is not visible here.",
      });
      continue;
    }

    if (DANGEROUS_COMMANDS.has(name)) {
      const known = patterns.length > 0;
      if (!known) {
        findings.push({
          severity: "dangerous",
          command: command.text,
          reason: "Destructive or system-level command.",
        });
      }
      continue;
    }

    const removeFindings = removeItemFindings(command, name);
    if (removeFindings.length > 0) {
      findings.push(...removeFindings);
      continue;
    }

    if (name.startsWith("invoke-")) {
      findings.push({
        severity: "mutating",
        command: command.text,
        reason: "Invoke-* calls a cmdlet, method or web endpoint; check what it targets.",
      });
      continue;
    }

    if (patterns.length > 0) continue;

    if (MUTATING_VERBS.has(verb(name))) {
      findings.push({
        severity: "mutating",
        command: command.text,
        reason: `The ${verb(name)}-* verb changes state.`,
      });
      continue;
    }

    if (READONLY_VERBS.has(verb(name))) {
      findings.push({
        severity: "readonly",
        command: command.text,
        reason: `The ${verb(name)}-* verb only reads or formats data.`,
      });
      continue;
    }

    findings.push({
      severity: "mutating",
      command: command.text,
      reason: "Unrecognized command; assume it can change state until reviewed.",
    });
  }

  // Redirection (`>` / `>>`) writes files without an Out-* cmdlet.
  if (parsed.redirections > 0) {
    findings.push({
      severity: "mutating",
      command: source,
      reason: "Redirection writes to a file.",
    });
  }

  const severityOrder: Risk[] = ["readonly", "mutating", "dangerous", "invalid"];
  let verdict: Risk = "readonly";
  for (const finding of findings) {
    if (severityOrder.indexOf(finding.severity) > severityOrder.indexOf(verdict)) {
      verdict = finding.severity;
    }
  }

  const seen = new Set<string>();
  const unique = findings.filter((finding) => {
    const key = `${finding.severity}|${finding.command}|${finding.reason}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });

  const exitCode = verdict === "invalid" ? 2 : verdict === "dangerous" ? 4 : verdict === "mutating" ? 3 : 0;

  return {
    verdict,
    exitCode,
    source,
    findings: unique,
    commands: parsed.commands,
    parseErrors: parsed.parseErrors,
    hereStrings: parsed.hereStrings,
    redirections: parsed.redirections,
  };
}

function asArray<T>(value: unknown): T[] {
  if (Array.isArray(value)) return value as T[];
  if (value === null || value === undefined) return [];
  return [value as T];
}

export function normalizeParse(raw: unknown): ParseResult {
  const root = (raw ?? {}) as Record<string, unknown>;
  return {
    commands: asArray<Record<string, unknown>>(root.commands).map((row) => ({
      name: row.name == null ? null : String(row.name),
      text: String(row.text ?? ""),
      elements: asArray<string>(row.elements).map(String),
      args: asArray<string>(row.args).map(String),
      invocation: String(row.invocation ?? ""),
    })),
    parseErrors: asArray<Record<string, unknown>>(root.parseErrors).map((row) => ({
      message: String(row.message ?? ""),
      text: String(row.text ?? ""),
      line: Number(row.line ?? 0),
    })),
    hereStrings: Number(root.hereStrings ?? 0),
    redirections: Number(root.redirections ?? 0),
  };
}

let shimPath: string | null = null;

async function ensureShim(): Promise<string> {
  if (shimPath) return shimPath;
  const dir = await mkdtemp(join(tmpdir(), "psguard-"));
  const file = join(dir, "psguard.ps1");
  await writeFile(file, PSGUARD_PS, "utf8");
  shimPath = file;
  return file;
}

function killTree(pid: number | undefined): void {
  if (!pid) return;
  try {
    spawn("taskkill", ["/PID", String(pid), "/T", "/F"], { stdio: "ignore", windowsHide: true });
  } catch {
    /* best effort */
  }
}

function run(args: string[], timeoutMs = TIMEOUT_MS): Promise<string> {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", args[0], ...args.slice(1)],
      { stdio: ["ignore", "pipe", "pipe"], windowsHide: true },
    );
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      killTree(child.pid);
      child.kill();
    }, timeoutMs);
    child.stdout.on("data", (chunk) => (stdout += chunk.toString()));
    child.stderr.on("data", (chunk) => (stderr += chunk.toString()));
    child.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      if (timedOut) {
        reject(new Error(`psguard: powershell timed out after ${timeoutMs}ms`));
        return;
      }
      if (code !== 0) {
        reject(new Error(`psguard: powershell exited with ${code}: ${(stderr || stdout).trim().slice(0, 500)}`));
        return;
      }
      resolvePromise(stdout);
    });
  });
}

function lastJsonLine(stdout: string): unknown {
  const line = stdout
    .split(/\r?\n/)
    .map((entry) => entry.trim())
    .filter((entry) => entry.startsWith("{") && entry.endsWith("}"))
    .pop();
  if (!line) throw new Error(`psguard: unexpected output: ${stdout.trim().slice(0, 300)}`);
  return JSON.parse(line);
}

async function parseFile(file: string): Promise<ParseResult> {
  const shim = await ensureShim();
  return normalizeParse(lastJsonLine(await run([shim, "-Path", file])));
}

/** Check a script given as text. */
export async function checkScript(script: string): Promise<CheckResult> {
  if (typeof script !== "string" || script.trim().length === 0) {
    throw new Error("psguard: script is empty");
  }
  const dir = await mkdtemp(join(tmpdir(), "psguard-input-"));
  const file = join(dir, "input.ps1");
  await writeFile(file, script, "utf8");
  return classify(await parseFile(file), "inline");
}

/** Check a .ps1/.psm1 file on disk. */
export async function checkFile(path: string): Promise<CheckResult> {
  const full = resolve(path);
  const text = await readFile(full, "utf8");
  if (text.trim().length === 0) throw new Error(`psguard: ${full} is empty`);
  return classify(await parseFile(full), full);
}

