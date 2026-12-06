import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { checkFile, checkScript } from "./ops.js";

function json(value: unknown) {
  return { content: [{ type: "text" as const, text: JSON.stringify(value, null, 2) }] };
}

export function registerPsguardTools(server: McpServer): void {
  server.tool(
    "check_script",
    "Classify a PowerShell script before running it. Returns readonly, mutating, dangerous or invalid, with per-command findings. Parsed with the real PowerShell parser, so strings and here-strings are not mistaken for code.",
    { script: z.string().min(1).describe("PowerShell source to classify.") },
    async ({ script }) => json(await checkScript(script)),
  );

  server.tool(
    "check_file",
    "Classify a PowerShell file (.ps1/.psm1) before running it. Same verdicts as check_script.",
    { path: z.string().min(1).describe("Path to a PowerShell script on disk.") },
    async ({ path }) => json(await checkFile(path)),
  );
}
