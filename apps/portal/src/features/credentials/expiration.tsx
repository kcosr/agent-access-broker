import { useId } from "react";
import type { CredentialState } from "../../types";
import { expirationEntry, localDeadline, savedExpiration, type ExpirationInput } from "../../lib/expiration";
import { Badge, Field, Input, Select } from "../../workbench";

export function SavedExpiration({ credential }: { credential: CredentialState }) {
  const state = savedExpiration(credential);
  if (state === "never") return <span>No expiration</span>;
  if (state === "unknown") return <span className="wb-muted">Unknown</span>;
  const date = credential.metadata.expiresAt;
  if (state === "invalid" || typeof date !== "string") return <Badge tone="danger">Invalid expiration</Badge>;
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      {state === "expired" ? <Badge tone="danger">Expired</Badge> : state === "expiring_soon" && credential.status === "active" ? <Badge tone="warning">Expires soon</Badge> : null}
      <time dateTime={date}>{localDeadline(date)}</time>
    </span>
  );
}

export function ExpirationFields({ input, onChange, stored, disabled, now }: {
  input: ExpirationInput;
  onChange: (value: ExpirationInput) => void;
  stored: CredentialState | null;
  disabled: boolean;
  now: number;
}) {
  const name = useId();
  const { metadata, error, instants } = expirationEntry(input, now);
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  return (
    <fieldset className="pt-credential-expiration" disabled={disabled}>
      <legend>Expiration</legend>
      {stored ? (
        <p className="wb-small wb-fg-2">
          Current setting · <SavedExpiration credential={stored} />
        </p>
      ) : null}
      <div className="flex flex-col gap-2">
        {([
          ["unknown", "Unknown", "I don’t know when this token expires."],
          ["never", "No expiration", "The provider issued this token without an expiration."],
          ["date", "Expires on", null]
        ] as const).map(([choice, label, hint]) => (
          <label key={choice} className="flex items-baseline gap-2">
            <input type="radio" name={name} value={choice} aria-label={label} aria-describedby={hint ? `${name}-${choice}` : undefined} checked={input.choice === choice} onChange={() => onChange({ ...input, choice })} />
            <span>{label}{hint ? <span id={`${name}-${choice}`} className="block wb-muted wb-small">{hint}</span> : null}</span>
          </label>
        ))}
      </div>
      {input.choice === "date" ? (
        <>
          <div className="flex flex-wrap gap-2">
            <Field label="Expiration date">
              <Input required type="date" value={input.date} onChange={event => onChange({ ...input, date: event.target.value, instant: "" })} />
            </Field>
            <Field label="Expiration time">
              <Input required type="time" value={input.time} onChange={event => onChange({ ...input, time: event.target.value, instant: "" })} />
            </Field>
          </div>
          <p className="wb-small wb-fg-2">
            {zone}
            {metadata?.expiresAt ? <> · <time dateTime={metadata.expiresAt}>{metadata.expiresAt.slice(0, 16).replace("T", " ")} UTC</time></> : null}
          </p>
          {instants && instants.length > 1 ? (
            <Field label="Time offset">
              <Select required value={input.instant} onChange={event => onChange({ ...input, instant: event.target.value })}>
                <option value="" disabled>Choose an offset</option>
                {instants.map(value => (
                  <option key={value} value={value}>
                    {new Date(value).toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit", timeZoneName: "longOffset" })} · {value.slice(11, 16)} UTC
                  </option>
                ))}
              </Select>
            </Field>
          ) : null}
          {error ? <p role="status" className="wb-small wb-fg-2">{error}</p> : null}
        </>
      ) : (
        <p className="wb-small wb-fg-2">
          {input.choice === "never" ? "Based on your entry. The provider can still revoke this token. " : null}
          {stored?.metadata.expiresAt ? "Replacing the credential removes the current Broker cutoff." : "The Broker won’t set a cutoff."}
        </p>
      )}
      <p className="wb-small wb-muted">
        Use the provider’s expiration if you know it, or choose an earlier cutoff.
        The Broker stops using this credential at that time. A reminder appears in the portal seven days before it expires.
        This setting doesn’t change the provider’s token.
      </p>
    </fieldset>
  );
}
