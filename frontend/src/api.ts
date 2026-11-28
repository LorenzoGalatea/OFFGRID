import { invoke, isTauri } from "@tauri-apps/api/core";
import { z } from "zod";

const applicationScopeSchema = z.union([
  z.enum(["telegram", "discord", "browser"]),
  z.string().regex(/^app:[A-Za-z0-9_.-]{1,200}$/),
]);
export const scopeSchema = z.union([
  applicationScopeSchema,
  z.enum(["evening", "web", "uninstall", "workstation", "passwords"]),
]);
export type Scope = z.infer<typeof scopeSchema>;
const delay = z.number().int().min(1).max(1440);
export const policySchema = z.object({
  app_unlock_delay_minutes: delay.default(30),
  app_limits: z
    .array(
      z.object({
        id: applicationScopeSchema,
        enabled: z.boolean(),
        daily_limit_minutes: z.number().int().min(1).max(1440),
        unlock_delay_minutes: delay,
      }),
    )
    .max(512)
    .refine((rules) => new Set(rules.map((rule) => rule.id)).size === rules.length),
  evening: z.object({
    timezone:z.string().min(1).max(100).default("Europe/Rome"),
    enabled: z.boolean(),
    start_minute: z.number().int().min(0).max(1439),
    end_minute: z.number().int().min(0).max(1439),
    unlock_delay_minutes: delay,
  }).refine(value => value.start_minute !== value.end_minute),
  web: z.object({
    enabled: z.boolean(),
    adult_content: z.boolean(),
    safe_search: z.boolean(),
    domains: z.array(z.string()),
    unlock_delay_minutes: delay,
  }),
  workstation: z.object({
    enabled: z.boolean(),
    allowed_apps: z.array(applicationScopeSchema).max(512),
    unlock_delay_minutes: delay,
  }).default({enabled: false, allowed_apps: [], unlock_delay_minutes: 30}),
  password_handler: z.object({enabled:z.boolean(),unlock_delay_minutes:delay}).default({enabled:false,unlock_delay_minutes:30}),
  uninstall: z.object({ protected: z.boolean(), unlock_delay_minutes: delay }),
});
export type Policy = z.infer<typeof policySchema>;
export const snapshotSchema = z.object({
  schema_version: z.literal(1),
  administrator_required: z.boolean().default(false),
  policy: policySchema,
  pending: z.array(
    z.object({
      id: z.number().int().nonnegative(),
      scope: scopeSchema,
      remaining_seconds: z.number().int().nonnegative(),
    }),
  ),
  usage_seconds: z.record(z.string(), z.number().nonnegative()),
  applications: z.array(z.object({
    id: applicationScopeSchema,
    name: z.string(),
    executable: z.string(),
    supported: z.boolean(),
    reason: z.string().nullable(),
  })).default([]),
  enforcement: z.object({
    mode: z.enum(["foreground", "process_runtime"]),
    status: z.enum(["active", "degraded", "disabled"]),
    message: z.string(),
  }).default({ mode: "foreground", status: "disabled", message: "Application control status is unavailable." }),
  diagnostics: z.object({
    session_type: z.string(),
    desktop: z.string(),
    distribution: z.string(),
    active_window_available: z.boolean(),
    enforcement_available: z.boolean(),
    web_filter_available: z.boolean(),
    safe_search_available: z.boolean(),
    uninstall_guard_available: z.boolean(),
    warnings: z.array(z.string()),
  }),
  clock_notice: z.boolean(),
  web_sync_required: z.boolean().default(false),
  workstation_available: z.boolean().default(false),
  password_handler_available: z.boolean().default(false),
  passwords_stored: z.boolean().default(false),
  password_keyring_id:z.string().regex(/^[a-f0-9]{32}$/).nullable().optional(),
  timezones:z.array(z.string().min(1).max(100)).default([]),
  verified_time: z.object({
    status:z.enum(["verified","verifying","holdover","unavailable","disabled"]),
    timezone:z.string().min(1).max(100),
    unix_seconds:z.number().int().nullable(),
    minute:z.number().int().min(0).max(1439).nullable(),
    last_sync_age_seconds:z.number().int().nonnegative().nullable(),
    message:z.string(),
  }).optional(),
  service_local_minute: z.number().int().min(0).max(1439).nullable().optional(),
  revealed_passwords: z.array(z.object({title:z.string(),password:z.string()})).optional(),
  web_protection: z.object({proxy_requested:z.boolean(),proxy_configured:z.boolean(),browsers:z.array(z.string()),engines:z.array(z.string()),warnings:z.array(z.string())}).nullable().optional(),
});
export type Snapshot = z.infer<typeof snapshotSchema>;
export type PasswordEntry = {title:string;password:string};
export type Request =
  | { action: "snapshot" }
  | { action: "store_passwords"; master_password:string; entries:PasswordEntry[]; unlock_delay_minutes:number }
  | { action: "read_passwords"; master_password:string }
  | { action: "apply_web_protection" }
  | { action: "save_policy"; policy: Policy }
  | { action: "request_unlock"; scope: Scope }
  | { action: "cancel_unlock"; request_id: number }
  | { action: "confirm_unlock"; request_id: number };
const responseSchema = z.object({
  ok: z.boolean(),
  data: snapshotSchema.optional(),
  error: z.string().optional(),
});
export async function requestService(request: Request): Promise<Snapshot> {
  if (!isTauri())
    throw new Error(
      "Open the OFFGRID desktop app to connect to the local service.",
    );
  const raw: unknown = await invoke("offgrid_request", { request });
  const result = responseSchema.safeParse(raw);
  if (!result.success)
    throw new Error("The service returned an invalid response.");
  if (!result.data.ok)
    throw new Error(result.data.error ?? "Operation failed.");
  if (!result.data.data) throw new Error("Service state is missing.");
  return result.data.data;
}
export async function requestPasswordKeyring(request: {action:"store";entries:PasswordEntry[];unlock_delay_minutes:number}|{action:"read"}|{action:"adopt";master_password:string}):Promise<Snapshot>{
  if(!isTauri())throw new Error("Open the OFFGRID desktop app to use the Linux keyring.");
  const raw:unknown=await invoke("offgrid_password_request",{request});
  const result=responseSchema.safeParse(raw);
  if(!result.success)throw new Error("Invalid password service response.");
  if(!result.data.ok||!result.data.data)throw new Error(result.data.error??"Password operation failed.");
  return result.data.data;
}
export function delayFromParts(hours: number, minutes: number): number | null {
  if (
    !Number.isInteger(hours) ||
    !Number.isInteger(minutes) ||
    hours < 0 ||
    hours > 24 ||
    minutes < 0 ||
    minutes > 59
  )
    return null;
  const total = hours * 60 + minutes;
  return total >= 1 && total <= 1440 ? total : null;
}
export const names: Record<Scope, string> = {
  telegram: "Telegram",
  discord: "Discord",
  browser: "Browser",
  evening: "Evening break",
  web: "Web filter",
  uninstall: "Uninstall",
  workstation: "Workstation",
  passwords: "Password handler",
};
export function formatDuration(seconds: number): string {
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}
