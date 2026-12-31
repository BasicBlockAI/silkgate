import type { Diagnostic } from "../utils/diagnostics-helpers";
import { CopyButton, Icon } from "./Controls";
import { GeoIpDownloadButton, type GeoIpDownloadProps } from "./GeoIpDownloadButton";

interface DiagnosticsProps extends GeoIpDownloadProps {
  alerts: readonly Diagnostic[];
  dismiss: (id: Diagnostic["id"]) => void;
  onEditToml: () => void;
  onConfigureProxy?: () => void;
}

function DiagnosticAction({ id, ...props }: DiagnosticsProps & { id: Diagnostic["id"] }) {
  const { messages, onEditToml, onConfigureProxy, busy } = props;
  const copy = messages.diagnostics;
  switch (id) {
    case "geoip_unloaded":
      return <GeoIpDownloadButton {...props} />;
    case "missing_forwarded_proto":
      return <CopyButton value={copy.nginxDirective} label={copy.copyDirective} messages={messages} />;
    case "untrusted_private_proxy":
    case "untrusted_cdn":
      return (
        <button
          type="button"
          class="btn"
          disabled={busy}
          onClick={onConfigureProxy ?? onEditToml}
        >
          <Icon name={onConfigureProxy ? "globe" : "file"} />
          {onConfigureProxy ? copy.configureProxy : copy.editToml}
        </button>
      );
  }
}

export function DiagnosticsBanner(props: DiagnosticsProps) {
  const { alerts, dismiss, messages } = props;
  const copy = messages.diagnostics;
  if (!alerts.length) return null;

  return (
    <section class="diagnostics-stack" aria-label={copy.title}>
      {alerts.map((item) => {
        const { id, severity } = item;
        const { title, detail, remedy } = messages.help.diagnostics[id];
        const ip = "ip" in item ? item.ip : "";
        const dismissLabel = copy.dismiss.replace("{title}", title);
        return (
          <article key={id} class="diag-card" data-severity={severity}>
            <details class="diag-content">
              <summary class="diag-heading">
                <h2>
                  <Icon name={severity === "warn" ? "network" : "globe"} size={16} />
                  {title}
                </h2>
                {ip && <code class="diag-ip">{ip}</code>}
                {"hits" in item && (
                  <span class="badge badge-warn">{copy.requests.replace("{hits}", item.hits.toLocaleString())}</span>
                )}
                <Icon name="down" size={14} />
              </summary>
              <div class="diag-body">
                <p>{detail.replace("{ip}", ip)}</p>
                <p>
                  {remedy.replace("{ip}", ip)}
                  {id === "missing_forwarded_proto" && <code>{copy.nginxDirective}</code>}
                </p>
              </div>
            </details>
            <DiagnosticAction id={id} {...props} />
            <button
              type="button"
              class="icon-button"
              aria-label={dismissLabel}
              title={dismissLabel}
              onClick={() => dismiss(id)}
            >
              <Icon name="close" />
            </button>
          </article>
        );
      })}
    </section>
  );
}
