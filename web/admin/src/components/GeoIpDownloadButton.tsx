import type { AdminLocaleMessages } from "../i18n/types";
import { Icon } from "./Controls";

export interface GeoIpDownloadProps {
  messages: AdminLocaleMessages;
  busy: boolean;
  updatingGeoIp: boolean;
  onUpdateGeoIp: () => Promise<boolean>;
}

export function GeoIpDownloadButton({ messages, busy, updatingGeoIp, onUpdateGeoIp }: GeoIpDownloadProps) {
  const copy = messages.diagnostics;
  return (
    <button type="button" class="btn-primary" disabled={busy} aria-busy={updatingGeoIp} onClick={onUpdateGeoIp}>
      {updatingGeoIp ? <span class="spinner" aria-hidden="true" /> : <Icon name="download" />}
      {updatingGeoIp ? copy.downloading : copy.download}
    </button>
  );
}
