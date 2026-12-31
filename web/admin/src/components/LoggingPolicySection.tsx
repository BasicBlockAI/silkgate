import {
  DEFAULT_LOGGING,
  type AdminConfigResponse,
  type EventLogMode,
  type LogDetail,
  type LogScope,
} from "../api/client";
import type { AdminLocaleMessages } from "../i18n/types";
import {
  type AdvancedPolicyDraft,
  isValidLogMaxFiles,
  isValidLogSize,
  parseLogExcludePathsInput,
} from "../utils/policy-helpers";
import { Field, Group, Limit } from "./SettingsFields";
import { SwitchToggle } from "./SwitchToggle";

interface LoggingPolicySectionProps {
  messages: AdminLocaleMessages;
  config: AdminConfigResponse;
  droppedEvents?: number;
  draft: AdvancedPolicyDraft;
  update: (patch: Partial<AdvancedPolicyDraft>) => void;
}

export function LoggingPolicySection({
  messages,
  config,
  droppedEvents,
  draft,
  update,
}: LoggingPolicySectionProps) {
  const { policyEditor: copy, ui } = messages;
  const help = messages.help.advanced;
  const { logging } = draft;
  const activeLogging = config.logging ?? DEFAULT_LOGGING;

  return (
    <Group id="logging-settings" icon="terminal" title={copy.loggingTitle}>
      <Field label={copy.loggingMode} description={help.loggingMode}>
        <select
          value={logging.event_log}
          onChange={(event) => {
            const size = logging.max_file_size_mb;
            const files = logging.max_files;
            update({
              logging: {
                ...logging,
                event_log: event.currentTarget.value as EventLogMode,
                max_file_size_mb: isValidLogSize(size) ? size : (activeLogging.max_file_size_mb ?? 10),
                max_files: isValidLogMaxFiles(files) ? files : (activeLogging.max_files ?? 5),
              },
            });
          }}
        >
          <option value="off">{copy.loggingOff}</option>
          <option value="file">{copy.loggingFile}</option>
          <option value="stdout">{copy.loggingStdout}</option>
        </select>
      </Field>
      <Field label={copy.loggingScope} description={help.loggingScope}>
        <select
          value={logging.scope}
          disabled={logging.event_log === "off"}
          onChange={(event) =>
            update({ logging: { ...logging, scope: event.currentTarget.value as LogScope } })
          }
        >
          <option value="security">{copy.loggingScopeSecurity}</option>
          <option value="blocked">{copy.loggingScopeBlocked}</option>
          <option value="all">{copy.loggingScopeAll}</option>
        </select>
      </Field>
      <Field label={copy.loggingDetail} description={help.loggingDetail}>
        <select
          value={logging.detail}
          disabled={logging.event_log === "off"}
          onChange={(event) =>
            update({ logging: { ...logging, detail: event.currentTarget.value as LogDetail } })
          }
        >
          <option value="minimal">{copy.loggingDetailMinimal}</option>
          <option value="standard">{copy.loggingDetailStandard}</option>
          <option value="forensic">{copy.loggingDetailForensic}</option>
        </select>
      </Field>
      <Limit
        label={copy.loggingSize}
        description={help.loggingSize}
        min={0}
        max={1024}
        disabled={logging.event_log !== "file"}
        notice={
          logging.event_log === "file" ? (
            <small class="setting-caption" role="status">
              {logging.max_file_size_mb === 0
                ? copy.loggingBudgetUnlimited
                : copy.loggingBudgetCap
                    .replace("{files}", String((logging.max_files || 5) + 1))
                    .replace(
                      "{total}",
                      String((logging.max_file_size_mb || 0) * ((logging.max_files || 5) + 1)),
                    )}
            </small>
          ) : undefined
        }
        value={logging.max_file_size_mb}
        onChange={(max_file_size_mb) => update({ logging: { ...logging, max_file_size_mb } })}
      />
      <Limit
        label={copy.loggingMaxFiles}
        description={help.loggingMaxFiles}
        min={1}
        max={30}
        disabled={logging.event_log !== "file" || logging.max_file_size_mb === 0}
        value={logging.max_files}
        onChange={(max_files) => update({ logging: { ...logging, max_files } })}
      />
      <SwitchToggle
        checked={logging.compress_rotated}
        disabled={logging.event_log !== "file" || logging.max_file_size_mb === 0}
        label={copy.loggingCompress}
        description={help.loggingCompress}
        onChange={(compress_rotated) => update({ logging: { ...logging, compress_rotated } })}
      />
      <SwitchToggle
        checked={logging.redact_sensitive_query}
        disabled={logging.event_log === "off"}
        label={copy.loggingRedactQuery}
        description={help.loggingRedactQuery}
        onChange={(redact_sensitive_query) => update({ logging: { ...logging, redact_sensitive_query } })}
      />
      <SwitchToggle
        checked={logging.propagate_request_id}
        label={copy.loggingPropagateReqId}
        description={help.loggingPropagateReqId}
        onChange={(propagate_request_id) => update({ logging: { ...logging, propagate_request_id } })}
      />
      <SwitchToggle
        checked={logging.exclude_health_checks}
        disabled={logging.event_log === "off"}
        label={copy.loggingExcludeHealth}
        description={help.loggingExcludeHealth}
        onChange={(exclude_health_checks) => update({ logging: { ...logging, exclude_health_checks } })}
      />
      <SwitchToggle
        checked={logging.exclude_static_assets}
        disabled={logging.event_log === "off" || logging.scope !== "all"}
        label={copy.loggingExcludeStatic}
        description={help.loggingExcludeStatic}
        onChange={(exclude_static_assets) => update({ logging: { ...logging, exclude_static_assets } })}
      />
      <Field
        label={copy.loggingExcludePaths}
        description={help.loggingExcludePaths}
        error={
          parseLogExcludePathsInput(draft.loggingExcludePathsInput ?? "")
            ? undefined
            : ui.badPattern
        }
      >
        <textarea
          rows={3}
          placeholder={copy.loggingExcludePathsPlaceholder}
          disabled={logging.event_log === "off"}
          value={draft.loggingExcludePathsInput ?? ""}
          onInput={(event) => update({ loggingExcludePathsInput: event.currentTarget.value })}
        />
      </Field>
      <div class="between">
        <small>
          {copy.loggingPath} <code>{activeLogging.file}</code>
        </small>
        {droppedEvents !== undefined && (
          <span class={droppedEvents ? "badge badge-warn" : "badge"}>
            {copy.loggingDropped} · {droppedEvents}
          </span>
        )}
      </div>
    </Group>
  );
}
