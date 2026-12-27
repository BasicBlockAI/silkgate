import type { ComponentChildren } from "preact";
import { useLayoutEffect, useRef } from "preact/hooks";

export function StudioDock({ children }: { children: ComponentChildren }) {
  const dock = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    const bar = dock.current;
    const editor = bar?.parentElement;
    if (!bar || !editor) return;

    // The dock can gain rows on narrow screens, on zoom or when an error appears.
    const revealFocus = () => {
      const field = document.activeElement;
      if (!field || !editor.contains(field) || bar.contains(field)) return;
      const setting = field.closest(".setting-field") ?? field;
      const overlap = setting.getBoundingClientRect().bottom - bar.getBoundingClientRect().top;
      if (overlap > -12) setting.scrollIntoView({ block: "nearest" });
    };
    const observer = new ResizeObserver(() => {
      editor.style.setProperty("--dock-height", `${bar.offsetHeight}px`);
      revealFocus();
    });
    observer.observe(bar);
    editor.addEventListener("focusin", revealFocus);
    return () => {
      observer.disconnect();
      editor.removeEventListener("focusin", revealFocus);
      editor.style.removeProperty("--dock-height");
    };
  }, []);

  return <div class="dock" ref={dock}>{children}</div>;
}
