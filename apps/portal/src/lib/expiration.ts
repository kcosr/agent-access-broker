import type { CredentialExpiration, CredentialState } from "../types";

export function savedExpiration({ metadata, expiration }: Pick<CredentialState, "metadata" | "expiration">) {
  return expiration === "unknown" && (metadata.expiresAt != null || "neverExpires" in metadata) ? "invalid" : expiration;
}

export function localDeadline(value: string) {
  return new Date(value).toLocaleString(undefined, {
    year: "numeric", month: "short", day: "numeric", hour: "numeric", minute: "2-digit", timeZoneName: "short"
  });
}

export type ExpirationInput = {
  choice: "unknown" | "never" | "date";
  date: string;
  time: string;
  instant: string;
};

export const UNKNOWN_EXPIRATION: ExpirationInput = { choice: "unknown", date: "", time: "", instant: "" };

/**
 * Find every instant that reads back as the entered wall time in the viewer's
 * zone. Try the offsets on both sides of a possible change, including changes
 * of less than an hour. Date's normal constructor silently adjusts DST gaps.
 */
export function localInstants(date: string, time: string) {
  const wall = `${date}T${time}`;
  const utc = Date.parse(`${wall}:00Z`);
  if (!Number.isFinite(utc) || new Date(utc).toISOString().slice(0, 16) !== wall) return [];
  const day = 86_400_000;
  const offsets = new Set([utc - day, utc, utc + day].map(ms => new Date(ms).getTimezoneOffset()));
  const instants: string[] = [];
  for (const offset of offsets) {
    const actual = new Date(utc + offset * 60_000);
    if (actual.getTimezoneOffset() === offset) instants.push(actual.toISOString());
  }
  return instants.sort();
}

type ExpirationResult = { metadata: CredentialExpiration | null; error?: string; instants?: string[] };

export function expirationEntry(input: ExpirationInput, now: number): ExpirationResult {
  if (input.choice === "unknown") return { metadata: {} };
  if (input.choice === "never") return { metadata: { neverExpires: true } };
  if (!input.date || !input.time) return { metadata: null, error: "Choose a date and a time." };
  const instants = localInstants(input.date, input.time);
  if (!instants.length) return { metadata: null, error: "This local time does not exist. Choose another time." };
  const expiresAt = instants.length === 1 ? instants[0] : input.instant;
  if (!instants.includes(expiresAt)) return { metadata: null, instants, error: "This time occurs twice. Choose the intended offset." };
  if (Date.parse(expiresAt) <= now) return { metadata: null, instants, error: "Choose a future time." };
  return { metadata: { expiresAt }, instants };
}
