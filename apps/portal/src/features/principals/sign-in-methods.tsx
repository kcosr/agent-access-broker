import type { SignInMethods } from "../../types";
import { Badge } from "../../workbench";

export const LOCAL_SIGN_IN_EXPLANATION = "Local sign-in skips Microsoft MFA and Conditional Access, and disabling the Microsoft account doesn't disable it.";
export const LOCAL_SIGN_IN_ACKNOWLEDGMENT = "I authorize local password sign-in for this user independently of Microsoft sign-in.";

export function signInCategory(methods: SignInMethods): "microsoft" | "local" | "both" | "none" {
  const local = methods.localPassword === "active";
  const microsoft = methods.microsoft === "active";
  return local ? microsoft ? "both" : "local" : microsoft ? "microsoft" : "none";
}

export function SignInMethodBadges({ methods, awaitingMicrosoft = false }: { methods: SignInMethods; awaitingMicrosoft?: boolean }) {
  const category = signInCategory(methods);
  return <span className="flex flex-wrap gap-1" aria-label="Sign-in methods">
    {awaitingMicrosoft ? <Badge tone="info">Awaiting first Microsoft sign-in</Badge> : null}
    {methods.microsoft === "active" ? <Badge>Microsoft</Badge> : null}
    {methods.localPassword === "active" ? <Badge tone={category === "both" ? "warning" : "neutral"}>Local password{category === "both" ? " (independent)" : ""}</Badge> : null}
    {category === "none" && !awaitingMicrosoft ? <span className="wb-muted">No active methods</span> : null}
  </span>;
}
