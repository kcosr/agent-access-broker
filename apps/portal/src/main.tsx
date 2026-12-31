import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider } from "react-router/dom";
import { applyStoredTheme } from "./workbench";
// The app stylesheet declares the cascade-layer order; the kit lands in `wb`.
import "./styles.css";
import "./workbench/styles/index.css";
import { THEME_KEY } from "./app/theme";
import { LiveLocationProvider, type LiveLocationSource } from "./app/live-location";
import { createPortalRouter } from "./app/router";

applyStoredTheme(THEME_KEY);

const queryClient = new QueryClient({
  defaultOptions: {
    queries: { retry: false, refetchOnWindowFocus: false, staleTime: 30_000 }
  }
});

const router = createPortalRouter();
let popSeq = 0;
let lastRouterLocation = router.state.location;
// Subscribes first, so every later subscriber reads the updated count.
router.subscribe((state) => {
  if (state.historyAction === "POP" && state.location !== lastRouterLocation) {
    popSeq += 1;
  }
  lastRouterLocation = state.location;
});
const liveLocation: LiveLocationSource = {
  getLocation: () => ({
    location: router.state.location,
    historyAction: router.state.historyAction,
    popSeq
  }),
  subscribe: (onChange) => router.subscribe(onChange)
};

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <LiveLocationProvider source={liveLocation}>
        <RouterProvider router={router} />
      </LiveLocationProvider>
    </QueryClientProvider>
  </StrictMode>
);
