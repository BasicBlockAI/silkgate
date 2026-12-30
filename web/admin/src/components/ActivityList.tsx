import type { ComponentChildren } from "preact";
import { useState } from "preact/hooks";
import type { InterceptRecord } from "../api/client";
import type { AdminLocaleMessages } from "../i18n/types";
import {
  resolveEffectiveInterceptAction,
  resolveInterceptBadgeTone,
} from "../utils/inspector-helpers";
import { formatInterceptNetworkTag } from "../utils/policy-helpers";
import { CopyButton, Icon } from "./Controls";

interface ActivityProps {
  items: readonly InterceptRecord[];
  messages: AdminLocaleMessages;
  actions?: (item: InterceptRecord) => ComponentChildren;
  onFilterQuery?: (query: string) => void;
  onFilterDomain?: (host: string) => void;
  onInspect?: (held: boolean) => void;
}

const clock = new Intl.DateTimeFormat("en-GB", { timeStyle: "medium" });

function Forensics({
  row,
  effectiveAction,
  messages,
  onFilterQuery,
  onFilterDomain,
}: {
  onFilterQuery?: ActivityProps["onFilterQuery"];
  onFilterDomain?: ActivityProps["onFilterDomain"];
  row: InterceptRecord;
  effectiveAction: string;
  messages: AdminLocaleMessages;
}) {
  const { ui, intercepts: copy, topAsns } = messages;
  const network = formatInterceptNetworkTag(row);
  const classification = row.is_datacenter ? topAsns.datacenterBadge : topAsns.ispBadge;
  return (
    <dl class="forensics" id={`details-${row.id}`}>
      {row.verify_detail && (
        <div class={`forensic-diagnosis ${effectiveAction === "failed_challenge" ? "err" : "warn"}`}>
          <dt>{copy.colVerifyDetail}</dt>
          <dd>
            <span>{copy.verifyDetails[row.verify_detail] ?? row.verify_detail}</span>
            <code>{row.verify_detail}</code>
          </dd>
        </div>
      )}
      <div>
        <dt>{copy.colMethodPath}</dt>
        <dd>
          <code>
            {row.method} {row.host ? `${row.host}${row.path}` : row.path}
          </code>
          <CopyButton
            value={row.host ? `${row.host}${row.path}` : row.path}
            label={`${ui.copy} · ${ui.path}`}
            messages={messages}
            compact
          />
          {row.host && onFilterDomain && (
            <button class="btn small" onClick={() => onFilterDomain(row.host!)}>
              {copy.filterDomain}
            </button>
          )}
        </dd>
      </div>
      <div>
        <dt>{copy.colIp}</dt>
        <dd>
          <code>{row.client_ip}</code>
          <CopyButton value={row.client_ip} label={`${ui.copy} · ${copy.colIp}`} messages={messages} compact />
          {onFilterQuery && (
            <button class="btn small" onClick={() => onFilterQuery(row.client_ip)}>
              {copy.filterIp}
            </button>
          )}
        </dd>
      </div>
      <div>
        <dt>{copy.colNetwork}</dt>
        <dd>
          {network === "-" ? ui.noNetwork : network}
          {row.asn || row.is_datacenter ? ` · ${classification}` : ""}
        </dd>
      </div>
      <div>
        <dt>{copy.colCategory}</dt>
        <dd>{copy.categories[row.category] ?? row.category}</dd>
      </div>
      <div>
        <dt>{copy.colReason}</dt>
        <dd>{copy.reasons[row.reason] ?? row.reason}</dd>
      </div>
      <div>
        <dt>{ui.codes}</dt>
        <dd>
          <code>
            {row.reason} · {row.category} · {effectiveAction}
            {row.verify_detail ? ` · ${row.verify_detail}` : ""}
          </code>
        </dd>
      </div>
      <div class="agent">
        <dt>{ui.userAgent}</dt>
        <dd>
          <code>{row.user_agent || copy.userAgentEmpty}</code>
          {row.user_agent && (
            <CopyButton
              value={row.user_agent}
              messages={messages}
              label={`${ui.copy} · ${ui.userAgent}`}
              compact
            />
          )}
        </dd>
      </div>
    </dl>
  );
}

export function ActivityList({
  items,
  messages,
  actions,
  onInspect,
  onFilterQuery,
  onFilterDomain,
}: ActivityProps) {
  const [expanded, setExpanded] = useState<number | null>(null);
  const [hover, setHover] = useState(false);
  const [focus, setFocus] = useState(false);
  const [snapshot, setSnapshot] = useState(items);
  const held = expanded !== null || hover || focus;
  const rows = held ? snapshot : items;
  const copy = messages.intercepts;

  function capture() {
    if (!held) setSnapshot(items);
  }

  function toggle(id: number) {
    capture();
    const next = expanded === id ? null : id;
    setExpanded(next);
    onInspect?.(next !== null);
  }

  return (
    <div
      class={`event-list ${actions ? "with-actions" : ""}`}
      onPointerEnter={(event) => {
        if (event.pointerType === "mouse") {
          capture();
          setHover(true);
        }
      }}
      onPointerLeave={() => setHover(false)}
      onFocusIn={(event) => {
        if ((event.target as HTMLElement).matches(":focus-visible")) {
          capture();
          setFocus(true);
        }
      }}
      onFocusOut={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget as Node | null)) setFocus(false);
      }}
    >
      <div class="event-grid column-names">
        <span>{copy.colTime}</span>
        <span>{copy.colMethodPath}</span>
        <span>{copy.colNetwork}</span>
        <span>{copy.colReason}</span>
        <span>{copy.colAction}</span>
        {actions && <span>{copy.colOperation}</span>}
      </div>
      {rows.map((row) => {
        const nowUnix = Math.floor(Date.now() / 1000);
        const effectiveAction = resolveEffectiveInterceptAction(
          row.action,
          row.timestamp_unix,
          nowUnix,
        );
        const badgeTone = resolveInterceptBadgeTone(effectiveAction);
        const network = formatInterceptNetworkTag(row);
        const open = expanded === row.id;
        const reason = copy.reasons[row.reason] ?? row.reason;
        return (
          <article
            class="event"
            key={row.id}
            data-open={open}
            onKeyDown={(event) => {
              if (!open || event.key !== "Escape") return;
              toggle(row.id);
              event.currentTarget.querySelector<HTMLButtonElement>(".event-summary")?.focus();
            }}
          >
            <div class="event-grid">
              <button
                class="event-summary"
                onClick={() => toggle(row.id)}
                aria-expanded={open}
                aria-controls={open ? `details-${row.id}` : undefined}
              >
                <time>{clock.format(row.timestamp_unix * 1000)}</time>
                <span class="request" title={row.host ? `${row.host}${row.path}` : row.path}>
                  <b>{row.method}</b>
                  {row.host && <small class="host-tag">{row.host}</small>}
                  <code class="truncate">{row.path}</code>
                </span>
                <span class="source" title={network === "-" ? row.client_ip : network}>
                  <span class="truncate">{row.client_ip}</span>
                  {row.is_datacenter && <span class="badge">{messages.ui.datacenter}</span>}
                  {network !== "-" && <small class="truncate">{network}</small>}
                </span>
                <span class="reason truncate" title={reason}>
                  {reason}
                </span>
                <span class={`outcome badge badge-${badgeTone}`}>
                  {copy.actions[effectiveAction] ?? effectiveAction}
                </span>
                <Icon name="down" />
              </button>
              {actions && <div class="remedies">{actions(row)}</div>}
            </div>
            {open && (
              <Forensics
                {...{ row, effectiveAction, messages, onFilterQuery, onFilterDomain }}
              />
            )}
          </article>
        );
      })}
    </div>
  );
}
