import { useLayoutEffect, useRef } from "preact/hooks";

/** A keyboard save must see the latest keystroke, even before the next paint. */
export function useSaveShortcut(active: boolean, save: () => Promise<void>) {
  const latest = useRef(save);
  latest.current = save;
  useLayoutEffect(() => {
    if (!active) return;
    const shortcut = (event: KeyboardEvent) => {
      if (!(event.ctrlKey || event.metaKey) || event.key.toLowerCase() !== "s") return;
      event.preventDefault();
      if (!event.repeat) void latest.current();
    };
    window.addEventListener("keydown", shortcut);
    return () => window.removeEventListener("keydown", shortcut);
  }, [active]);
}
