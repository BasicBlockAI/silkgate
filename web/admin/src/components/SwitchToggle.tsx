import { useId } from "preact/hooks";

export function SwitchToggle({
  checked,
  disabled,
  label,
  description,
  onChange,
}: {
  checked: boolean;
  disabled?: boolean;
  label: string;
  description?: string;
  onChange: (nextChecked: boolean) => void;
}) {
  const descriptionId = useId();
  return (
    <button
      type="button"
      role="switch"
      class="switch"
      aria-label={label}
      aria-describedby={description ? descriptionId : undefined}
      aria-checked={checked}
      disabled={disabled}
      onClick={() => onChange(!checked)}
    >
      <span class="track" />
      <span>
        {label}
        {description && <small class="setting-caption" id={descriptionId}>{description}</small>}
      </span>
    </button>
  );
}
