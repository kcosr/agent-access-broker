import { afterEach, expect, test, vi } from "vitest";
import { brokerApi } from "../src/api";
import { portalQueryKeys } from "../src/lib/portal-queries";
import type { Session } from "../src/types";

const session: Session = { authenticated: true, principal: "alice", role: "user", selfServiceEnabled: false };
afterEach(() => vi.unstubAllGlobals());

for (const administered of [false, true]) {
  test(`${administered ? "administered" : "personal"} key pages use an opaque cursor without repeating initial filters`, async () => {
    const cursor = "opaque+/=&?continuation";
    const first = { keys: [{ keyId: "ak_first" }], nextCursor: cursor };
    const second = { keys: [{ keyId: "ak_second" }], nextCursor: null };
    const fetch = vi.fn()
      .mockResolvedValueOnce(new Response(JSON.stringify({ ok: true, result: first })))
      .mockResolvedValueOnce(new Response(JSON.stringify({ ok: true, result: second })));
    vi.stubGlobal("fetch", fetch);
    const read = (cursor = "") => administered ? brokerApi.adminAccessKeys(session, "owner/with spaces", cursor) : brokerApi.accessKeys(session, cursor);
    expect(await read()).toEqual(first);
    // No automatic collection or speculative next-page read.
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(await read(cursor)).toEqual(second);
    const initial = new URL(fetch.mock.calls[0]![0], "https://broker.example.test");
    const continuation = new URL(fetch.mock.calls[1]![0], "https://broker.example.test");
    expect(initial.pathname).toBe(administered ? "/v1/admin/access-keys" : "/v1/access-keys");
    expect(Object.fromEntries(initial.searchParams)).toEqual({ ...(administered ? { principal: "owner/with spaces" } : {}), includeRevoked: "true", includeExpired: "true", limit: "50" });
    expect(continuation.pathname).toBe(initial.pathname);
    expect(Object.fromEntries(continuation.searchParams)).toEqual({ cursor, limit: "50" });
    for (const [, options] of fetch.mock.calls) {
      expect(options.cache).toBe("no-store");
      expect(options.credentials).toBe("same-origin");
    }
  });

  test(`${administered ? "administered" : "personal"} page errors propagate for session handling and retry`, async () => {
    const fetch = vi.fn().mockResolvedValue(new Response(JSON.stringify({ ok: false, reasonCode: "identity_required", error: { message: "Sign in again" } }), { status: 401 }));
    vi.stubGlobal("fetch", fetch);
    const request = administered ? brokerApi.adminAccessKeys(session, "alice", "cursor") : brokerApi.accessKeys(session, "cursor");
    await expect(request).rejects.toMatchObject({ name: "ApiError", status: 401, reasonCode: "identity_required" });
    expect(fetch).toHaveBeenCalledTimes(1);
  });
}

test("key page caches separate viewers, owners and cursors", () => {
  expect(portalQueryKeys.ownAccessKeys("alice")).not.toEqual(portalQueryKeys.ownAccessKeys("alice", "next"));
  expect(portalQueryKeys.ownAccessKeys("alice", "next")).not.toEqual(portalQueryKeys.ownAccessKeys("bob", "next"));
  expect(portalQueryKeys.adminAccessKeys("admin", "alice", "next")).not.toEqual(portalQueryKeys.adminAccessKeys("admin", "bob", "next"));
});
