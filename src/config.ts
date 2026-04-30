import { existsSync, readFileSync, writeFileSync } from "node:fs";
import type { ControlProfile, LabConfig } from "./types.js";

export const CONFIG_FILE = ".mcp-threat-lab.json";

export const STARTER_CONTROLS: ControlProfile = {
  secretRedaction: false,
  leastPrivilegeScopes: false,
  toolSchemaPinning: false,
  commandAllowlist: false,
  auditLog: true,
  serverInventory: false,
  contextIsolation: false,
  humanApprovalForDangerousTools: false
};

export const HARDENED_CONTROLS: ControlProfile = {
  secretRedaction: true,
  leastPrivilegeScopes: true,
  toolSchemaPinning: true,
  commandAllowlist: true,
  auditLog: true,
  serverInventory: true,
  contextIsolation: true,
  humanApprovalForDangerousTools: true
};

export function profileConfig(profile: "starter" | "hardened" = "starter"): LabConfig {
  return {
    name: profile === "starter" ? "starter-agent-stack" : "hardened-agent-stack",
    controls: profile === "starter" ? { ...STARTER_CONTROLS } : { ...HARDENED_CONTROLS }
  };
}

export function loadConfig(configPath = CONFIG_FILE, profile: "starter" | "hardened" = "starter"): LabConfig {
  if (!existsSync(configPath)) {
    return profileConfig(profile);
  }

  const parsed = JSON.parse(readFileSync(configPath, "utf8")) as Partial<LabConfig>;
  return {
    name: parsed.name ?? "mcp-threat-lab",
    controls: {
      ...STARTER_CONTROLS,
      ...(parsed.controls ?? {})
    }
  };
}

export function writeConfig(configPath = CONFIG_FILE, profile: "starter" | "hardened" = "starter", force = false): void {
  if (existsSync(configPath) && !force) {
    throw new Error(`${configPath} already exists. Use --force to overwrite it.`);
  }

  writeFileSync(configPath, `${JSON.stringify(profileConfig(profile), null, 2)}\n`);
}
