import { useEffect } from "react";
import { topLayer } from "../workbench";

type Watcher = EventTarget & { destroy(): void };

/** Use the browser's platform dismissal gesture while a portal overlay is open. */
export function useOverlayDismissal(): void {
  useEffect(() => {
    const { CloseWatcher } = window as Window & { CloseWatcher?: new () => Watcher };
    if (!CloseWatcher) return;

    let watcher: Watcher | null = null;
    const sync = () => {
      if (!topLayer()) {
        watcher?.destroy();
        watcher = null;
      } else if (!watcher) {
        watcher = new CloseWatcher();
        watcher.addEventListener("close", () => {
          watcher = null;
          if (topLayer()) {
            (document.activeElement ?? document).dispatchEvent(
              new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true, composed: true })
            );
          }
          sync();
        });
      }
    };

    // Some layers mount their surface, while the mobile sidebar toggles its hidden attribute.
    const observer = new MutationObserver(sync);
    observer.observe(document.body, { subtree: true, childList: true, attributeFilter: ["hidden"] });
    sync();
    return () => {
      observer.disconnect();
      watcher?.destroy();
    };
  }, []);
}
