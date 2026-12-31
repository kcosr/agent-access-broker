// Stable access to the active data router's synchronous location and history
// action, so rapid consecutive URL edits merge against live router state even
// before a React transition commits.
import { createContext, useContext, useSyncExternalStore, type ReactNode } from "react";
import { useLocation, useNavigationType, type Location, type NavigationType } from "react-router";

export type LiveRouterLocation = {
  location: Location;
  historyAction: NavigationType;
  /** Monotonic count of browser history POP transitions on the data router, or null outside LiveLocationProvider. */
  popSeq: number | null;
};

type LiveLocationGetter = () => LiveRouterLocation;

/** The data router's live state; `subscribe` reports changes after `getLocation` reflects them. */
export type LiveLocationSource = {
  getLocation: LiveLocationGetter;
  subscribe: (onChange: () => void) => () => void;
};

const LiveLocationContext = createContext<LiveLocationSource | null>(null);

export function LiveLocationProvider({ source, children }: { source: LiveLocationSource; children: ReactNode }) {
  return <LiveLocationContext.Provider value={source}>{children}</LiveLocationContext.Provider>;
}

/**
 * Returns a stable getter for the live router state when mounted under
 * `LiveLocationProvider`, falling back to rendered router hooks otherwise.
 */
export function useLiveLocationGetter(): LiveLocationGetter {
  const source = useContext(LiveLocationContext);
  const location = useLocation();
  const historyAction = useNavigationType();
  return source?.getLocation ?? (() => ({ location, historyAction, popSeq: null }));
}

const subscribeToNothing = () => () => {};

/**
 * The live `popSeq`. Renders the caller on every browser Back/Forward, even one
 * that leaves the rendered location unchanged.
 */
export function useLivePopSeq(): number | null {
  const source = useContext(LiveLocationContext);
  return useSyncExternalStore(source?.subscribe ?? subscribeToNothing, () => source?.getLocation().popSeq ?? null);
}
