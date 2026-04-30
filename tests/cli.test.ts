import { describe, expect, it } from "vitest";
import { parseArgs, VERSION } from "../src/cli.js";

describe("cli", () => {
  it("exports the package version", () => {
    expect(VERSION).toBe("0.1.0");
  });

  it("parses flags and positionals", () => {
    const parsed = parseArgs(["run", "--format", "json", "--include=prompt", "extra"]);

    expect(parsed.command).toBe("run");
    expect(parsed.flags.format).toBe("json");
    expect(parsed.flags.include).toBe("prompt");
    expect(parsed.positionals).toEqual(["extra"]);
  });

  it("supports top-level flags without a command", () => {
    const parsed = parseArgs(["--version"]);

    expect(parsed.command).toBe("");
    expect(parsed.flags.version).toBe(true);
  });
});
