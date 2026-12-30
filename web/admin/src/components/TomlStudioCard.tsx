import { useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import {
  adminApi,
  UnauthorizedError,
  type RawTomlReadResponse,
  type RawTomlValidateResponse,
} from "../api/client";
import type { AdminLocaleMessages } from "../i18n/types";
import { extractTomlErrorLocation, tomlLineRange } from "../utils/error-messages";
import { downloadFile } from "../utils/download";
import { GatewayErrorDetail } from "./GatewayErrorDetail";
import type { StudioProps } from "./PolicyEditorPanel";
import { StudioDock } from "./StudioDock";
import { useSaveShortcut } from "./useSaveShortcut";
import { CopyButton, Icon } from "./Controls";

interface ValidationProps {
  messages: AdminLocaleMessages;
  result: RawTomlValidateResponse;
  onJump: (line: number) => void;
}

function Validation({ messages, result, onJump }: ValidationProps) {
  const notice = useRef<HTMLDivElement>(null);
  const { tomlStudio: copy, policyEditor: editor } = messages;
  const { summary, error } = result;
  const location = !result.valid && error ? extractTomlErrorLocation(error) : null;
  useLayoutEffect(() => {
    notice.current?.scrollIntoView({ block: "center" });
  }, [result]);
  return (
    <div ref={notice} class={`notice ${result.valid ? "ok" : "err"}`} role="status">
      <strong>{result.valid ? copy.validBannerTitle : copy.invalidBannerTitle}</strong>
      {result.valid && summary ? (
        <div class="tools">
          <span>
            {copy.summaryUpstream} <code>{summary.upstream_target}</code>
          </span>
          {!!summary.sites_count && (
            <span>
              {copy.summarySites} <b>{summary.sites_count}</b>
            </span>
          )}
          <span>
            {copy.summaryMode}{" "}
            <b>{summary.protection_mode === "observe" ? editor.modeObserveTitle : editor.modeEnforceTitle}</b>
          </span>
          <span>
            {copy.summaryRoutes} <b>{summary.routes_count}</b>
          </span>
          <span>
            {copy.summaryDynamicSig} <b>{summary.dynamic_sig_routes_count}</b>
          </span>
          <span>
            {copy.summaryIpRules}{" "}
            <b>
              {summary.allow_ips_count} / {summary.deny_ips_count}
            </b>
          </span>
        </div>
      ) : (
        <>
          {error && <GatewayErrorDetail raw={error} messages={messages} />}
          {location && (
            <button class="btn small" onClick={() => onJump(location.line)}>
              {copy.jumpToLine.replace("{line}", String(location.line))}
            </button>
          )}
        </>
      )}
    </div>
  );
}

export function TomlStudioCard({
  token,
  config,
  messages,
  expired,
  busy,
  write,
  setDirty,
  active,
}: StudioProps) {
  const editor = useRef<HTMLTextAreaElement>(null);
  const [file, setFile] = useState<RawTomlReadResponse | null>(null);
  const [text, setText] = useState("");
  const [validating, setValidating] = useState(false);
  const [failed, setFailed] = useState(false);
  const appliedConfig = useRef<typeof config>();
  const [attempt, setAttempt] = useState(0);
  const [result, setResult] = useState<RawTomlValidateResponse | null>(null);
  const { tomlStudio: copy, ui } = messages;
  const dirty = !!file && file.toml !== text;
  const disabled = validating || busy;

  useLayoutEffect(() => {
    // The loading placeholder can be too short to scroll the selected tab to the top.
    const tab = document.activeElement;
    if (file && tab?.id === "studio-toml") tab.scrollIntoView({ block: "start" });
  }, [file]);

  useEffect(() => {
    if (config === appliedConfig.current) return;
    let current = true;
    setFailed(false);
    setFile(null);
    setResult(null);
    adminApi
      .fetchRawToml(token)
      .then((source) => {
        if (!current) return;
        setText(source.toml);
        setFile(source);
      })
      .catch((error) => {
        if (!current) return;
        if (error instanceof UnauthorizedError) expired();
        else setFailed(true);
      });
    return () => {
      current = false;
    };
  }, [token, config, expired, attempt]);

  function edit(next: string) {
    setText(next);
    setDirty(next !== file?.toml);
    setResult(null);
  }

  function jumpToLine(line: number) {
    const textarea = editor.current;
    if (!textarea) return;
    const range = tomlLineRange(textarea.value, line);
    if (!range) return;
    const lineHeight = parseFloat(getComputedStyle(textarea).lineHeight);
    const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    textarea.focus({ preventScroll: true });
    textarea.setSelectionRange(range.start, range.end);
    textarea.scrollIntoView({ block: "center" });
    textarea.scrollTo({
      top: Math.max(0, (line - 0.5) * lineHeight - textarea.clientHeight / 2),
      left: 0,
      behavior: reducedMotion ? "instant" : "smooth",
    });
  }

  async function validate() {
    setValidating(true);
    try {
      setResult(await adminApi.validateRawToml(token, text));
    } catch (error) {
      if (error instanceof UnauthorizedError) expired();
      else
        setResult({
          valid: false,
          error: error instanceof Error ? error.message : messages.statusBanner.loadFailed,
        });
    } finally {
      setValidating(false);
    }
  }

  async function apply() {
    if (!dirty || disabled || result?.valid === false) return;
    await write(async () => {
      const applied = await adminApi.applyRawToml(token, text).catch((error) => {
        if (error instanceof Error && extractTomlErrorLocation(error.message)) {
          setResult({ valid: false, error: error.message });
        }
        throw error;
      });
      appliedConfig.current = applied.config;
      setResult(null);
      setDirty(false);
      setFile({ toml: applied.toml, backing_path: file?.backing_path ?? null });
      setText(applied.toml);
      return applied.config;
    }, "savedHotReloaded");
  }

  useSaveShortcut(active, apply);

  if (!file) {
    return (
      <div class="panel connecting" role="status">
        {failed ? (
          <>
            {messages.statusBanner.loadFailed}
            <button class="btn" onClick={() => setAttempt(attempt + 1)}>
              {ui.retry}
            </button>
          </>
        ) : (
          messages.header.loading
        )}
      </div>
    );
  }

  return (
    <section class="panel editor raw">
      <div class="between">
        <h2>
          <Icon name="file" size={19} />
          {copy.title}
        </h2>
        <div class="tools">
          <CopyButton value={text} label={copy.copyButton} messages={messages} />
          <button class="btn" onClick={() => downloadFile("silkgate.toml", text, "application/toml;charset=utf-8")}>
            <Icon name="download" />
            {copy.downloadButton}
          </button>
        </div>
      </div>
      <p>{copy.subtitle}</p>
      <details class="settings toml-ref">
        <summary>
          <Icon name="code" />
          {messages.help.toml.title}
          <Icon name="down" />
        </summary>
        <div class="reference-grid">
          {Object.entries(messages.help.toml.sections).map(([section, fields]) => (
            <section key={section}>
              <h3><code>{section}</code></h3>
              <dl>
                {Object.entries(fields).map(([name, guidance]) => (
                  <div key={name}>
                    <dt><code>{name}</code></dt>
                    <dd>{guidance}</dd>
                  </div>
                ))}
              </dl>
            </section>
          ))}
        </div>
      </details>
      <div>
        <p class="immutable-hint">
          <Icon name="lock" size={14} /> {copy.immutableNotice}
        </p>
        <div class="file-label">
          {copy.backingFileLabel} <code>{file.backing_path || copy.inMemoryBadge}</code>
        </div>
        <textarea
          ref={editor}
          class="toml"
          wrap="off"
          spellcheck={false}
          value={text}
          aria-label={copy.title}
          readOnly={disabled}
          onInput={(event) => edit(event.currentTarget.value)}
        />
        {result && <Validation messages={messages} result={result} onJump={jumpToLine} />}
        <StudioDock>
          <button class="btn" disabled={disabled} onClick={validate}>
            <Icon name="check" />
            {validating ? copy.validating : copy.validateButton}
          </button>
          <div class="tools">
            <button class="btn" disabled={disabled || !dirty} onClick={() => edit(file.toml)}>
              {copy.reloadFromActiveButton}
            </button>
            <kbd>{ui.shortcut}</kbd>
            <button
              class="btn-primary"
              aria-keyshortcuts="Control+S Meta+S"
              onClick={apply}
              disabled={!dirty || disabled || result?.valid === false}
            >
              {busy ? copy.applying : copy.applyButton}
            </button>
          </div>
        </StudioDock>
      </div>
    </section>
  );
}
