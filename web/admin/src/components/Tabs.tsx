import type { ComponentChildren } from "preact";
import { navigateTabs } from "../utils/tabs";

interface TabsProps<Key extends string> {
  id: string;
  label: string;
  value: Key;
  options: readonly { id: Key; label: ComponentChildren }[];
  onChange: (key: Key) => void;
}

export function Tabs<Key extends string>({ id, label, value, options, onChange }: TabsProps<Key>) {
  return (
    <div class="seg-group" role="tablist" aria-label={label} onKeyDown={navigateTabs}>
      {options.map((item) => (
        <button
          key={item.id}
          type="button"
          role="tab"
          id={`${id}-${item.id}`}
          aria-controls={id}
          aria-selected={value === item.id}
          tabIndex={value === item.id ? 0 : -1}
          class="seg-btn"
          onClick={() => onChange(item.id)}
        >
          {item.label}
        </button>
      ))}
    </div>
  );
}

export function TabPanel({
  id,
  value,
  children,
}: {
  id: string;
  value: string;
  children: ComponentChildren;
}) {
  return (
    <div role="tabpanel" id={id} aria-labelledby={`${id}-${value}`} tabIndex={0}>
      {children}
    </div>
  );
}
