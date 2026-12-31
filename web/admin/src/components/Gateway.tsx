import type { ComponentChildren } from "preact";
import { useEffect, useState } from "preact/hooks";
import { adminApi, type AdminSessionStatus } from "../api/client";
import { type ApplyConfig, type Connection, useGateway } from "../api/useGateway";
import type { AdminLocaleMessages } from "../i18n/types";
import { ChangePasswordDialog } from "./ChangePasswordDialog";
import { Icon, Mark } from "./Controls";
import { DiagnosticsBanner } from "./DiagnosticsBanner";
import { GatewayErrorDetail } from "./GatewayErrorDetail";
import { AuditLogsPanel } from "./AuditLogsPanel";
import { InterceptsPanel } from "./InterceptsPanel";
import { OverviewPanel } from "./OverviewPanel";
import { PolicyEditorPanel } from "./PolicyEditorPanel";
import { DEFAULT_USERNAME } from "./SignIn";
import { Tabs, TabPanel } from "./Tabs";
import type { TrendWindowSelection } from "./TrafficTrendsCard";

interface GatewayProps extends Connection {
  messages: AdminLocaleMessages;
  session: AdminSessionStatus;
  preferences: ComponentChildren;
}

type Workspace = "overview" | "intercepts" | "policies";
type LogsViewMode = "live" | "audit";
const clock = new Intl.DateTimeFormat("en-GB", { timeStyle: "medium" });

export function Gateway(props: GatewayProps) {
  const { token, session, messages, preferences, lock } = props;
  const { header, nav, ui } = messages;
  const [dirty, setDirty] = useState(false);
  const [changingPassword, setChangingPassword] = useState(false);
  const {
    config,
    diagnostics,
    telemetry,
    refresh,
    resetTelemetry,
    paused,
    setPaused,
    stale,
    expired,
    busy,
    updatingGeoIp,
    write,
    notice,
    notify,
  } = useGateway(props, dirty, changingPassword);
  const [active, setActive] = useState<Workspace>("overview");
  const [logsMode, setLogsMode] = useState<LogsViewMode>("live");
  const [auditWindow, setAuditWindow] = useState<TrendWindowSelection | null>(null);
  const [manualRefreshNonce, setManualRefreshNonce] = useState(0);
  const [leaving, setLeaving] = useState(false);
  const [crawlerJump, setCrawlerJump] = useState(0);
  const [tomlJump, setTomlJump] = useState(0);
  const [loggingJump, setLoggingJump] = useState(0);
  const [cdnJump, setCdnJump] = useState(0);
  const username = session.username || DEFAULT_USERNAME;
  const observe = config?.security.protection_mode === "observe";
  const gear = telemetry?.metrics.gearbox;
  const title = { overview: ui.title, intercepts: nav.liveIntercepts, policies: nav.policies };

  useEffect(() => {
    if (!dirty) return;
    const warn = (event: BeforeUnloadEvent) => {
      event.preventDefault();
      event.returnValue = true;
    };
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [dirty]);

  function open(workspace: Workspace) {
    setActive(workspace);
    window.scrollTo(0, 0);
    document.getElementById(`workspace-${workspace}`)?.focus({ preventScroll: true });
  }

  async function signOut() {
    if (dirty && !window.confirm(ui.discardSignOut)) return;
    setLeaving(true);
    try {
      await adminApi.logout();
      lock(false);
    } catch {
      notify({ message: "signOutFailed", error: true });
      setLeaving(false);
    }
  }

  const quickChange: ApplyConfig = async (operation, message) => {
    if (!dirty) return write(operation, message);
    notify({ message: "pending", error: true });
    return false;
  };
  const onUpdateGeoIp = () => quickChange(() => adminApi.updateGeoIp(token), "geoIpUpdated");

  return (
    <>
      <header class="masthead">
        <div class="wrap mast-row">
          <div class="brand" title={messages.appTitle}>
            <Mark />
            {ui.brand}
          </div>
          <nav aria-label={messages.appTitle}>
            <Tabs<Workspace>
              id="workspace"
              label={messages.appTitle}
              value={active}
              onChange={open}
              options={[
                {
                  id: "overview",
                  label: (
                    <>
                      <Icon name="overview" />
                      {nav.overview}
                    </>
                  ),
                },
                {
                  id: "intercepts",
                  label: (
                    <>
                      <Icon name="pulse" />
                      {nav.liveIntercepts}
                      <span class="tab-count">{telemetry?.events.length ?? 0}</span>
                    </>
                  ),
                },
                {
                  id: "policies",
                  label: (
                    <>
                      <Icon name="studio" />
                      {nav.policies}
                      {dirty && <span class="dot" aria-label={messages.policyEditor.unsavedChangesBadge} />}
                    </>
                  ),
                },
              ]}
            />
          </nav>
          {preferences}
          <div
            class="account"
            tabIndex={0}
            title={session.entry_path ? `${ui.entry} · ${session.entry_path}` : username}
          >
            <span class="avatar">{username.slice(0, 1).toUpperCase()}</span>
            <span class="account-name">{username}</span>
            <span class="account-info" role="tooltip">
              {username}
              {session.entry_path && (
                <>
                  <br />
                  {ui.entry} <code>{session.entry_path}</code>
                </>
              )}
            </span>
          </div>
          {session.auth_required && session.auth_mode !== "none" && (
            <button
              class="icon-button change-password"
              onClick={() => setChangingPassword(true)}
              disabled={busy || leaving}
              title={messages.auth.changePassword}
              aria-label={messages.auth.changePassword}
              aria-haspopup="dialog"
            >
              <Icon name="lock" />
              <span>{messages.auth.changePassword}</span>
            </button>
          )}
          {session.auth_required && (
            <button
              class="signout"
              onClick={signOut}
              disabled={busy || leaving}
              title={ui.signOut}
              aria-label={ui.signOut}
            >
              <Icon name="exit" />
              <span>{ui.signOut}</span>
            </button>
          )}
        </div>
      </header>

      {changingPassword && (
        <ChangePasswordDialog
          {...{ messages, token, username, expired }}
          onClose={() => setChangingPassword(false)}
          onUpdated={() => {
            setChangingPassword(false);
            notify({ message: "passwordUpdated" });
          }}
        />
      )}
      <main class="wrap dashboard">
        <header class="workspace-header">
          <div>
            <div class="headline">
              <h1>{title[active]}</h1>
              {config && (
                <span class={`badge badge-${observe ? "warn" : "ok"}`}>
                  <span class="dot" />
                  {observe ? header.observeModeBadge : header.enforceModeBadge}
                </span>
              )}
              {config?.gearbox.enabled && gear && (
                <span class={`badge badge-${gear.active_gear === "escalated" ? "warn" : "accent"}`}>
                  <Icon name="studio" />
                  {messages.gearbox.statusLabel} ·{" "}
                  {gear.active_gear === "escalated"
                    ? messages.gearbox.gearEscalated
                    : messages.gearbox.gearNormal}{" "}
                  · {gear.origin_stress_pct}%
                </span>
              )}
            </div>
            {config && (
              <div class="topology">
                <Icon name="route" size={15} />
                <span>
                  {header.proxyLabel} <code>{config.proxy_bind}</code>
                </span>
                <Icon name="arrow" size={14} />
                <span>
                  {header.originLabel} <code>{config.upstream_target}</code>
                </span>
                {!!config.sites?.length && (
                  <span class="badge badge-accent">
                    {header.sitesCountBadge.replace("{count}", String(config.sites.length))}
                  </span>
                )}
              </div>
            )}
          </div>
          {telemetry && (
            <div class="live-tools">
              <span class={stale ? "err" : paused ? "warn" : "ok"}>
                <span class="dot" />
                {stale ? ui.stale : paused ? ui.paused : ui.live}
              </span>
              <time title={ui.updated}>{clock.format(telemetry.updated)}</time>
              <div class="button-pair">
                <button class="btn" onClick={() => setPaused(!paused)}>
                  <Icon name={paused ? "play" : "pause"} size={14} />
                  {paused ? ui.resume : ui.pause}
                </button>
                <button
                  class="btn"
                  title={header.refresh}
                  aria-label={header.refresh}
                  onClick={() => {
                    refresh();
                    setManualRefreshNonce((value) => value + 1);
                  }}
                >
                  <Icon name="refresh" />
                </button>
              </div>
              {active !== "policies" && (
                <button
                  class="btn"
                  disabled={busy}
                  onClick={() => {
                    if (window.confirm(ui.confirmResetStats)) void resetTelemetry();
                  }}
                >
                  <Icon name="trash" size={14} />
                  {ui.resetStats}
                </button>
              )}
            </div>
          )}
        </header>

        {config && (
          <DiagnosticsBanner
            {...{ messages, busy, updatingGeoIp, onUpdateGeoIp, ...diagnostics }}
            onEditToml={() => {
              setTomlJump((value) => value + 1);
              open("policies");
            }}
            onConfigureProxy={() => {
              setCdnJump((value) => value + 1);
              open("policies");
            }}
          />
        )}
        {notice && (
          <div class={`toast notice ${notice.error ? "err" : "ok"}`} role={notice.error ? "alert" : "status"}>
            <div>
              {notice.message === "pending" || notice.message === "signOutFailed"
                ? ui[notice.message]
                : messages.statusBanner[notice.message]}
              {notice.rawDetail && <GatewayErrorDetail raw={notice.rawDetail} messages={messages} />}
            </div>
            <button class="icon-button" aria-label={ui.close} onClick={() => notify(null)}>
              <Icon name="close" />
            </button>
          </div>
        )}
        <TabPanel id="workspace" value={active}>
          {config && telemetry ? (
            <>
              {active === "overview" && (
                <OverviewPanel
                  {...{ messages, config, busy, updatingGeoIp, onUpdateGeoIp, ...telemetry }}
                  onSetAsnRule={(asn, mode) =>
                    quickChange(() => adminApi.setAsnRule(token, asn, mode), "asnRuleUpdated")
                  }
                  onSetCountryRule={(country, mode) =>
                    quickChange(
                      () => adminApi.setCountryRule(token, country, mode),
                      "countryRuleUpdated",
                    )
                  }
                  onOpenPolicies={() => {
                    setCrawlerJump((value) => value + 1);
                    open("policies");
                  }}
                  onOpenIntercepts={() => {
                    setLogsMode("live");
                    open("intercepts");
                  }}
                  onInspectTrendWindow={(selection) => {
                    setAuditWindow(selection);
                    setLogsMode("audit");
                    open("intercepts");
                  }}
                />
              )}
              {active === "intercepts" && (
                <div class="stack">
                  {(() => {
                    const logsModeSwitcher = (
                      <div class="seg-group logs-mode-switch" role="group" aria-label={nav.liveIntercepts}>
                        <button
                          type="button"
                          class="seg-btn"
                          aria-pressed={logsMode === "live"}
                          onClick={() => setLogsMode("live")}
                        >
                          <Icon name="pulse" size={15} />
                          {messages.auditLogs.tabLive}
                        </button>
                        <button
                          type="button"
                          class="seg-btn"
                          aria-pressed={logsMode === "audit"}
                          onClick={() => setLogsMode("audit")}
                        >
                          <Icon name="file" size={15} />
                          {messages.auditLogs.tabAudit}
                        </button>
                      </div>
                    );
                    return logsMode === "live" ? (
                      <InterceptsPanel
                        {...{ messages, config, busy }}
                        modeSwitcher={logsModeSwitcher}
                        items={telemetry.events}
                        onAllowlist={(path, host) =>
                          quickChange(() => adminApi.allowlistPath(token, path, host), "pathAllowlisted")
                        }
                        onSetIpRule={(ip, mode) =>
                          quickChange(() => adminApi.setIpRule(token, ip, mode), "ipRuleUpdated")
                        }
                        onSetCountryRule={(country, mode) =>
                          quickChange(
                            () => adminApi.setCountryRule(token, country, mode),
                            "countryRuleUpdated",
                          )
                        }
                      />
                    ) : (
                      <AuditLogsPanel
                        token={token}
                        config={config}
                        messages={messages}
                        modeSwitcher={logsModeSwitcher}
                        refreshNonce={manualRefreshNonce}
                        initialWindow={auditWindow}
                        onClearWindow={() => setAuditWindow(null)}
                        onConfigureLogging={() => {
                          setLoggingJump((value) => value + 1);
                          open("policies");
                        }}
                        expired={expired}
                      />
                    );
                  })()}
                </div>
              )}
              <div hidden={active !== "policies"}>
                <PolicyEditorPanel
                  droppedEvents={telemetry.metrics.event_logs_dropped_total}
                  {...{
                    messages,
                    config,
                    token,
                    write,
                    busy,
                    updatingGeoIp,
                    onUpdateGeoIp,
                    expired,
                    setDirty,
                    crawlerJump,
                    tomlJump,
                    loggingJump,
                    cdnJump,
                  }}
                  active={active === "policies" && !changingPassword}
                />
              </div>
            </>
          ) : (
            <div class="panel connecting" role="status">
              {stale ? (
                <>
                  {messages.statusBanner.loadFailed}
                  <button class="btn" onClick={refresh}>
                    {ui.retry}
                  </button>
                </>
              ) : (
                <>
                  <span class="spinner" />
                  {header.loading}
                </>
              )}
            </div>
          )}
        </TabPanel>
      </main>
    </>
  );
}
