import { beforeEach, describe, expect, it, vi } from "vitest";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { requestService, scopeSchema, snapshotSchema } from "./api";
vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn(), isTauri: vi.fn() }));
beforeEach(() => {
  vi.mocked(invoke).mockReset();
  vi.mocked(isTauri).mockReturnValue(true);
});
describe("local bridge", () => {
  it("does not send requests from a normal browser tab", async () => {
    vi.mocked(isTauri).mockReturnValue(false);
    await expect(requestService({ action: "snapshot" })).rejects.toThrow(
      "desktop app",
    );
    expect(invoke).not.toHaveBeenCalled();
  });
  it("rejects malformed responses and successes without state", async () => {
    vi.mocked(invoke).mockResolvedValueOnce({
      ok: true,
      data: { schema_version: 99 },
    });
    await expect(requestService({ action: "snapshot" })).rejects.toThrow(
      "invalid",
    );
    vi.mocked(invoke).mockResolvedValueOnce({ ok: true });
    await expect(requestService({ action: "snapshot" })).rejects.toThrow(
      "missing",
    );
  });
  it("reports service domain errors", async () => {
    vi.mocked(invoke).mockResolvedValueOnce({
      ok: false,
      error: "Delay has not elapsed.",
    });
    await expect(
      requestService({ action: "confirm_unlock", request_id: 8 }),
    ).rejects.toThrow("Delay has not elapsed.");
    expect(invoke).toHaveBeenCalledWith("offgrid_request", {
      request: { action: "confirm_unlock", request_id: 8 },
    });
  });
  it("accepts the current service snapshot with foreground accounting", async () => {
    const data = {
      schema_version: 1,
      policy: {
        app_unlock_delay_minutes: 30,
        app_limits: [{id: "telegram", enabled: false, daily_limit_minutes: 30, unlock_delay_minutes: 1}],
        evening: {enabled: false, start_minute: 1320, end_minute: 420, unlock_delay_minutes: 30},
        web: {enabled: true, adult_content: true, safe_search: true, domains: [], unlock_delay_minutes: 30},
        uninstall: {protected: false, unlock_delay_minutes: 30},
      },
      pending: [{id: 3, scope: "web", remaining_seconds: 0}],
      usage_seconds: {telegram: 5153},
      applications: [{id: "app:Zoom.desktop", name: "Zoom", executable: "/opt/zoom/ZoomLauncher", supported: true, reason: null}],
      enforcement: {mode: "foreground", status: "degraded", message: "Foreground observer is unavailable."},
      diagnostics: {session_type: "wayland", desktop: "ubuntu:GNOME", distribution: "Ubuntu 22.04.5 LTS", active_window_available: false, enforcement_available: false, web_filter_available: true, safe_search_available: true, uninstall_guard_available: false, warnings: []},
      clock_notice: false,
    };
    vi.mocked(invoke).mockResolvedValueOnce({ok: true, data});
    await expect(requestService({action: "snapshot"})).resolves.toMatchObject(data);
  });
});

describe("application identity", () => {
  it("accepts desktop IDs but rejects paths and unknown scopes", () => {
    expect(scopeSchema.safeParse("app:org.gnome.Calculator.desktop").success).toBe(true);
    expect(scopeSchema.safeParse("app:../../etc/passwd").success).toBe(false);
    expect(scopeSchema.safeParse("root").success).toBe(false);
  });
});

it("accepts both known accounting modes while rejecting unknown modes", () => {
  const schema = snapshotSchema.shape.enforcement;
  for (const mode of ["process_runtime", "foreground"]) {
    expect(schema.safeParse({mode, status: "active", message: "status"}).success).toBe(true);
  }
  expect(schema.safeParse({mode: "unknown", status: "active", message: "status"}).success).toBe(false);
});
