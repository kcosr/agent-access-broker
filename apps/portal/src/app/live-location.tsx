// Stable access to the active data router's synchronous location and history
// action, so rapid consecutive URL edits merge against live router state even
// before a React transition commits.
import { createContext, useContext, type ReactNode } from "react";
import { useLocation, useNavigationType, type Location, type NavigationType } from "react-router";

export type LiveRouterLocation = {
  location: Location;
  historyAction: NavigationType;
  /** Monotonic count of browser history POP transitions on the data router, or null outside LiveLocationProvider. */
  popSeq: number | null;
};

type LiveLocationGetter = () => LiveRouterLocation;

const LiveLocationContext = createContext<LiveLocationGetter | null>(null);

export function LiveLocationProvider({ getLocation, children }: { getLocation: LiveLocationGetter; children: ReactNode }) {
  return <LiveLocationContext.Provider value={getLocation}>{children}</LiveLocationContext.Provider>;
}

/**
 * Returns a stable getter for the live router state when mounted under
 * `LiveLocationProvider`, falling back to rendered router hooks otherwise.
 */
export function useLiveLocationGetter(): LiveLocationGetter {
  const getter = useContext(LiveLocationContext);
  const location = useLocation();
  const historyAction = useNavigationType();
  return getter ?? (() => ({ location, historyAction, popSeq: null }));
}
