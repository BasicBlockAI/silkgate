import { cloneElement, type ComponentChildren, type VNode } from "preact";
import { useId } from "preact/hooks";
import { Icon, type IconName } from "./Controls";

export function Group({
  id,
  icon,
  title,
  summary,
  children,
}: {
  id?: string;
  icon: IconName;
  title: ComponentChildren;
  summary?: ComponentChildren;
  children: ComponentChildren;
}) {
  return (
    <details class="settings" id={id}>
      <summary>
        <Icon name={icon} size={18} />
        {title}
        {summary && <span class="group-summary">{summary}</span>}
        <Icon name="down" />
      </summary>
      <div class="fields">{children}</div>
    </details>
  );
}

interface FieldProps {
  label: string;
  description: string;
  error?: string;
  hint?: string;
  notice?: ComponentChildren;
}

export function Field({ label, description, hint, notice, error, children }: FieldProps & { children: VNode }) {
  const id = useId();
  return (
    <label class="setting-field">
      <span>
        <span class="setting-title">
          <span id={id}>{label}</span>
          {hint !== undefined && <span class="duration" role="status">{hint}</span>}
        </span>
        <small class="setting-caption" id={`${id}-caption`}>{description}</small>
      </span>
      <span>
        {cloneElement(children, {
          "aria-labelledby": id,
          "aria-describedby": error ? `${id}-error ${id}-caption` : `${id}-caption`,
          "aria-invalid": !!error,
        })}
        {error && <small class="setting-caption err" id={`${id}-error`} role="alert">{error}</small>}
        {notice}
      </span>
    </label>
  );
}

export function Limit({
  value,
  min,
  max = 10000,
  disabled,
  onChange,
  ...field
}: FieldProps & {
  value: number;
  min: number;
  max?: number;
  disabled?: boolean;
  onChange: (value: number) => void;
}) {
  return (
    <Field {...field}>
      <input
        type="number"
        min={min}
        max={max}
        disabled={disabled}
        value={Number.isNaN(value) ? "" : value}
        required
        onInput={(event) => onChange(event.currentTarget.valueAsNumber)}
      />
    </Field>
  );
}
