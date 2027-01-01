import { createElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { expect, test, vi } from "vitest";
import { SystemPage } from "../src/features/system/system-page";
import type { ConfigStatusResult } from "../src/types";

const useConfigStatus = vi.hoisted(() => vi.fn());
vi.mock("../src/data/queries", () => ({ useConfigStatus }));
vi.mock("../src/app/session", () => ({ useSession: () => ({ session: { authenticated: true, role: "admin" } }) }));
vi.mock("../src/app/top-bar", () => ({ PortalPage: ({ children }: { children: ReactNode }) => children }));
vi.mock("../src/mutations/runtime", () => ({ useRuntimeActions: () => ({ confirmReload: vi.fn() }) }));

function renderStatus(isPlaceholderData: boolean) {
  useConfigStatus.mockReturnValue({
    isFetching: true, isPending: false, isError: false, isPlaceholderData,
    data: {
      ownership: null, managedStorage: null,
      audit: null, microsoftDirectory: { enabled: false, failingMappings: 0 },
      microsoftEnrollment: { available: false, tenantId: null },
      nodeId: "broker-west", generation: 8, policyGeneration: 0,
      loadedAt: "2026-12-01T00:00:00Z", configHash: "sample-hash",
      identityAuthority: "managed", policyAuthority: "managed",
      bodyHardCapBytes: 1024, reloadTimeoutMs: 30000, shutdownTimeoutMs: 30000
    } satisfies ConfigStatusResult
  });
  const html = renderToStaticMarkup(createElement(SystemPage));
  const reload = html.match(/<button\b.*?<\/button>/gs)?.find(button => button.includes("Reload config"));
  expect(reload).toBeDefined();
  return { html, reload };
}

test("System hides placeholder status and disables configuration reload", () => {
  const { html, reload } = renderStatus(true);
  expect(html).toContain('aria-label="Loading"');
  expect(html).not.toContain("broker-west");
  expect(html).not.toContain("sample-hash");
  expect(reload).toContain("disabled");
});

test("System retains the current status during refresh, including policy generation zero", () => {
  const { html, reload } = renderStatus(false);
  expect(html).toContain("broker-west");
  expect(html).toContain("sample-hash");
  expect(html).toContain("<dt>Policy generation</dt><dd>0</dd>");
  expect(reload).not.toContain("disabled");
});
