import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import { type SupportedLocale, hasSavedLocalePreference } from "../i18n";
import type { AdminLocaleMessages } from "../i18n/types";
import {
  adminApi,
  UnauthorizedError,
  type AdminConfigResponse,
  type InterceptRecord,
  type MetricsSnapshot,
} from "./client";
import { summarizeOverviewFunnel } from "../utils/inspector-helpers";
import { useDiagnostics } from "./useDiagnostics";

const POLL_INTERVAL = 4000;

export interface Sample {
  traffic: number;
  human: number;
  defense: number;
}

interface Telemetry {
  metrics: MetricsSnapshot;
  events: readonly InterceptRecord[];
  updated: Date;
  history: readonly Sample[];
}

interface Notice {
  message: keyof AdminLocaleMessages["statusBanner"] | "pending" | "signOutFailed";
  rawDetail?: string;
  error?: boolean;
}

export interface Connection {
  token: string;
  lock: (expired: boolean) => void;
  setLocale: (locale: SupportedLocale) => void;
}

export function useGateway({ token, lock, setLocale }: Connection, dirty: boolean, changingPassword: boolean) {
  const [config, setConfig] = useState<AdminConfigResponse>();
  const diagnostics = useDiagnostics(config);
  const [telemetry, setTelemetry] = useState<Telemetry>();
  const [paused, setPaused] = useState(false);
  const [stale, setStale] = useState(false);
  const [pendingWrite, setPendingWrite] = useState<Notice["message"] | null>(null);
  const busy = pendingWrite !== null;
  const [notice, notify] = useState<Notice | null>(null);
  const request = useRef(0);
  const loading = useRef(false);
  const configured = useRef(false);
  const configRevision = useRef(0);
  const serverConfigRevision = useRef<number | undefined>(undefined);
  const allowAutoConfigSync = useRef(true);
  const watchForwardedProto = useRef(false);
  useLayoutEffect(() => {
    allowAutoConfigSync.current = !dirty && !busy;
    watchForwardedProto.current =
      !dirty && !busy && diagnostics.alerts.some(({ id }) => id === "missing_forwarded_proto");
  }, [diagnostics.alerts, dirty, busy]);

  useLayoutEffect(() => {
    // A refresh started before an edit or a write may only update telemetry.
    configRevision.current++;
  }, [dirty, busy]);
  const expired = useCallback(() => lock(true), [lock]);

  const refresh = useCallback(
    async (includeConfig = false) => {
      if (loading.current) return;
      loading.current = true;
      const revision = ++request.current;
      const baseline = configRevision.current;
      const reloadConfig = !configured.current || includeConfig;
      try {
        const [metrics, records, settings] = await Promise.all([
          adminApi.fetchMetrics(token),
          adminApi.fetchIntercepts(token),
          reloadConfig || watchForwardedProto.current ? adminApi.fetchConfig(token) : undefined,
        ]);
        if (request.current !== revision) return;
        let effectiveSettings = settings;
        const revisionChangedOnDisk =
          !effectiveSettings &&
          allowAutoConfigSync.current &&
          records.config_revision !== undefined &&
          serverConfigRevision.current !== undefined &&
          records.config_revision !== serverConfigRevision.current;
        if (revisionChangedOnDisk) {
          effectiveSettings = await adminApi.fetchConfig(token);
          if (request.current !== revision) return;
        }
        // A background check must not reload the TOML editor on every poll.
        const protoCleared =
          watchForwardedProto.current &&
          effectiveSettings?.diagnostics?.missing_forwarded_proto_hits === 0;
        if (
          effectiveSettings &&
          (reloadConfig || protoCleared || revisionChangedOnDisk) &&
          baseline === configRevision.current &&
          (includeConfig || !configured.current || allowAutoConfigSync.current)
        ) {
          const locale = effectiveSettings.default_locale;
          if (!configured.current && !hasSavedLocalePreference() && (locale === "en" || locale === "zh-CN"))
            setLocale(locale);
          serverConfigRevision.current = effectiveSettings.config_revision;
          setConfig(effectiveSettings);
          configured.current = true;
        }
        const summary = summarizeOverviewFunnel(metrics);
        const sample = {
          traffic: summary.recent60sTotal,
          human: summary.humanAndExemptTotal,
          defense: summary.threatsMitigatedTotal,
        };
        const updated = new Date();
        setTelemetry((last) => ({
          metrics,
          updated,
          events: records.items,
          history: [...(last?.history.slice(-14) ?? []), sample],
        }));
        setStale(false);
      } catch (error) {
        if (request.current !== revision) return;
        if (error instanceof UnauthorizedError) expired();
        else setStale(true);
      } finally {
        if (request.current === revision) loading.current = false;
      }
    },
    [expired, token, setLocale],
  );

  useLayoutEffect(() => {
    // A poll with the old cookie can finish after the password rotation.
    if (paused || changingPassword) return;
    const tick = () => {
      if (!document.hidden) void refresh();
    };
    tick();
    const timer = setInterval(tick, POLL_INTERVAL);
    document.addEventListener("visibilitychange", tick);
    return () => {
      request.current++;
      loading.current = false;
      clearInterval(timer);
      document.removeEventListener("visibilitychange", tick);
    };
  }, [paused, changingPassword, refresh]);

  useEffect(() => {
    if (!notice || notice.error) return;
    const timer = setTimeout(() => notify(null), 3500);
    return () => clearTimeout(timer);
  }, [notice]);

  function reportFailure(error: unknown, message: Notice["message"]) {
    if (error instanceof UnauthorizedError) return expired();
    const rawDetail = error instanceof Error ? error.message : String(error);
    notify({ message, rawDetail, error: true });
  }

  async function write(operation: () => Promise<AdminConfigResponse>, message: Notice["message"]) {
    if (busy) return false;
    setPendingWrite(message);
    notify(null);
    try {
      const updated = await operation();
      serverConfigRevision.current = updated.config_revision;
      setConfig(updated);
      notify({ message });
      return true;
    } catch (error) {
      reportFailure(error, message === "geoIpUpdated" ? "geoIpUpdateFailed" : "saveFailed");
      return false;
    } finally {
      setPendingWrite(null);
    }
  }

  async function resetTelemetry() {
    if (busy) return false;
    setPendingWrite("telemetryReset");
    notify(null);
    try {
      const freshMetrics = await adminApi.resetMetrics(token);
      const summary = summarizeOverviewFunnel(freshMetrics);
      setTelemetry({
        metrics: freshMetrics,
        updated: new Date(),
        events: [],
        history: [
          {
            traffic: summary.recent60sTotal,
            human: 0,
            defense: 0,
          },
        ],
      });
      notify({ message: "telemetryReset" });
      return true;
    } catch (error) {
      reportFailure(error, "saveFailed");
      return false;
    } finally {
      setPendingWrite(null);
    }
  }

  return {
    config,
    diagnostics,
    telemetry,
    refresh: () => refresh(!dirty && !busy),
    resetTelemetry,
    paused,
    setPaused,
    stale,
    expired,
    busy,
    updatingGeoIp: pendingWrite === "geoIpUpdated",
    write,
    notice,
    notify,
  };
}

export type ApplyConfig = ReturnType<typeof useGateway>["write"];
