import { AppLink } from "../workbench";

/** The Agent Access Broker Bastion emblem (Slate & Copper). */
export function BrokerMark({ size = 24 }: { size?: number }) {
  return (
    <svg
      className="pt-broker-mark"
      width={size}
      height={size}
      viewBox="0 0 32 32"
      aria-hidden="true"
    >
      <path className="pt-broker-mark-seal" d="M8.5 1h15L31 8.5v15L23.5 31h-15L1 23.5v-15z" fill="#212630" />
      <path d="M8 8h6.8v16.2L8 19.6z" fill="#f0f2f5" />
      <path d="M17.2 8H24v6.6h-6.8z" fill="#f0f2f5" />
      <path d="M17.2 17H24v2.6l-6.8 4.6z" fill="#e5894b" />
    </svg>
  );
}

/** The application wordmark with the Bastion emblem, matching workbench-ui's Brand markup. */
export function BrokerBrand({ href }: { href?: string }) {
  const body = (
    <>
      <span className="wb-brand-mark pt-brand-mark" aria-hidden="true">
        <BrokerMark />
      </span>
      <span className="wb-brand-name">Agent Access Broker</span>
    </>
  );
  return href ? (
    <AppLink href={href} className="wb-brand">
      {body}
    </AppLink>
  ) : (
    <span className="wb-brand">{body}</span>
  );
}
