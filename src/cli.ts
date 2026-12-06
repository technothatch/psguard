import { readFileSync } from "node:fs";
import { checkFile, checkScript } from "./ops.js";

function usage(): never {
  console.error(
    [
      "usage: psguard check <script>",
      "       psguard check --file <path>",
      "       psguard check --stdin",
      "",
      "Classifies a PowerShell script as readonly, mutating, dangerous or invalid.",
      "Exit codes: 0 readonly, 3 mutating, 4 dangerous, 2 invalid.",
      "",
      "JSON is printed by default. The script is parsed with the real",
      "PowerShell parser, so text inside strings and here-strings is not",
      "mistaken for code.",
    ].join("\n"),
  );
  process.exit(2);
}

function arg(name: string): string | undefined {
  const args = process.argv.slice(2);
  const i = args.indexOf(name);
  return i === -1 ? undefined : args[i + 1];
}

function print(value: unknown): void {
  process.stdout.write(JSON.stringify(value, null, 2) + "\n");
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0];
  if (!cmd) usage();

  if (cmd !== "check") usage();

  const file = arg("--file");
  const stdin = args.includes("--stdin");
  const inline = args[1] && !args[1].startsWith("--") ? args[1] : undefined;

  let result;
  if (file) {
    if (stdin || inline) usage();
    result = await checkFile(file);
  } else if (stdin) {
    if (inline) usage();
    const text = readFileSync(0, "utf8");
    if (text.trim().length === 0) {
      console.error("psguard: --stdin received no input");
      process.exit(2);
    }
    result = await checkScript(text);
  } else if (inline) {
    result = await checkScript(inline);
  } else {
    usage();
  }

  print(result);
  process.exitCode = result.exitCode;
}

main().catch((err) => {
  console.error("psguard:", err instanceof Error ? err.message : err);
  process.exit(1);
});
