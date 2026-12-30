import { useEffect, useRef, useState } from "preact/hooks";
import {
  adminApi,
  UnauthorizedError,
  type BotsConfig,
  type OriginAgentDiscoveryReport,
  type OriginDiscoveryDraftTarget,
  type RouteRule,
  type SiteView,
} from "../api/client";
import type { AdminLocaleMessages } from "../i18n/types";
import {
  alignBotsWithConflicts,
  canonicalizeRouteHostScope,
  collectKnownRouteHosts,
  filterActiveBotConflicts,
  filterUnexemptedDiscoveryPaths,
  isValidUpstreamTarget,
  normalizeSimulatedHost,
  normalizeSiteRule,
} from "../utils/policy-helpers";
import { Icon } from "./Controls";

interface OriginDiscoveryPanelProps {
  token: string;
  messages: AdminLocaleMessages;
  bots: BotsConfig;
  routes: readonly RouteRule[];
  sites?: readonly SiteView[];
  savedSites?: readonly SiteView[];
  defaultTarget?: string;
  savedDefaultTarget?: string;
  onChangeBots: (nextBots: BotsConfig) => void;
  onExemptPaths: (patterns: readonly string[], scannedHost?: string | null) => void;
  expired: () => void;
}

function resolveUnsavedDraftTarget(
  selectedHost: string,
  sites?: readonly SiteView[],
  savedSites?: readonly SiteView[],
  defaultTarget?: string,
  savedDefaultTarget?: string,
): OriginDiscoveryDraftTarget | undefined {
  if (selectedHost) {
    const draftSite = (sites ?? []).find(
      (site) => canonicalizeRouteHostScope(site.host) === selectedHost,
    );
    if (!draftSite || !isValidUpstreamTarget(draftSite.target)) {
      return undefined;
    }
    const savedSite = (savedSites ?? []).find(
      (site) => canonicalizeRouteHostScope(site.host) === selectedHost,
    );
    const sameAsSaved =
      savedSite &&
      JSON.stringify(normalizeSiteRule(draftSite)) ===
        JSON.stringify(normalizeSiteRule(savedSite));
    if (sameAsSaved) {
      return undefined;
    }
    return {
      target: draftSite.target.trim(),
      ...(typeof draftSite.preserve_host === "boolean"
        ? { preserve_host: draftSite.preserve_host }
        : {}),
      ...(draftSite.target_host?.trim() ? { target_host: draftSite.target_host.trim() } : {}),
      ...(draftSite.target_sni?.trim() ? { target_sni: draftSite.target_sni.trim() } : {}),
    };
  }
  const cleanDefault = defaultTarget?.trim() ?? "";
  if (
    cleanDefault &&
    isValidUpstreamTarget(cleanDefault) &&
    savedDefaultTarget !== undefined &&
    cleanDefault !== savedDefaultTarget.trim()
  ) {
    return { target: cleanDefault };
  }
  return undefined;
}

export function OriginDiscoveryPanel({
  token,
  messages,
  bots,
  routes,
  sites,
  savedSites,
  defaultTarget,
  savedDefaultTarget,
  onChangeBots,
  onExemptPaths,
  expired,
}: OriginDiscoveryPanelProps) {
  const { policyEditor: copy } = messages;
  const knownHosts = collectKnownRouteHosts(sites, routes);
  const [userPickedGlobal, setUserPickedGlobal] = useState(false);
  const [selectedHost, setSelectedHost] = useState<string>(() => {
    const browserHost =
      typeof window !== "undefined" && window.location?.host
        ? normalizeSimulatedHost(window.location.host)
        : null;
    if (browserHost && knownHosts.includes(browserHost)) {
      return browserHost;
    }
    return canonicalizeRouteHostScope(sites?.[0]?.host) ?? "";
  });
  const activeSelectedHost = userPickedGlobal
    ? ""
    : selectedHost && knownHosts.includes(selectedHost)
      ? selectedHost
      : (canonicalizeRouteHostScope(sites?.[0]?.host) ?? knownHosts[0] ?? "");
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState(false);
  const [report, setReport] = useState<OriginAgentDiscoveryReport | null>(null);
  const scanGeneration = useRef(0);

  const actionLabels = {
    allow: copy.actionAllow,
    challenge: copy.actionChallenge,
    deny: copy.actionDeny,
  } as const;

  const pendingRoutes = report
    ? filterUnexemptedDiscoveryPaths(report.missing_exempt_routes, routes, report.scanned_host)
    : [];
  const pendingConflicts = report
    ? filterActiveBotConflicts(report.bot_conflicts, bots)
    : [];

  const draftTarget = resolveUnsavedDraftTarget(
    knownHosts.length > 0 ? activeSelectedHost : "",
    sites,
    savedSites,
    defaultTarget,
    savedDefaultTarget,
  );
  const draftTargetSignature = draftTarget ? JSON.stringify(draftTarget) : "";

  useEffect(() => {
    scanGeneration.current += 1;
    setScanning(false);
    setReport(null);
    setScanError(false);
  }, [activeSelectedHost, draftTargetSignature]);

  async function handleScanOrigin() {
    const requestGen = ++scanGeneration.current;
    setScanning(true);
    setScanError(false);
    try {
      const result =
        knownHosts.length > 0
          ? draftTarget
            ? await adminApi.discoverOrigin(token, activeSelectedHost, draftTarget)
            : await adminApi.discoverOrigin(token, activeSelectedHost)
          : draftTarget
            ? await adminApi.discoverOrigin(token, undefined, draftTarget)
            : await adminApi.discoverOrigin(token);
      if (scanGeneration.current === requestGen) {
        setReport(result);
      }
    } catch (err) {
      if (err instanceof UnauthorizedError) {
        expired();
        return;
      }
      if (scanGeneration.current === requestGen) {
        setScanError(true);
      }
    } finally {
      if (scanGeneration.current === requestGen) {
        setScanning(false);
      }
    }
  }

  return (
    <>
      <div class="between feeds">
        <div>
          <strong>{copy.discoveryTitle}</strong>
          <small class="setting-caption">{copy.discoveryDesc}</small>
        </div>
        <div class="tools">
          {knownHosts.length > 0 && (
            <select
              class="discovery-scope"
              aria-label={copy.discoveryDomainLabel}
              value={activeSelectedHost}
              disabled={scanning}
              onChange={(event) => {
                const nextVal = event.currentTarget.value;
                setUserPickedGlobal(nextVal === "");
                setSelectedHost(nextVal);
                setReport(null);
                setScanError(false);
              }}
            >
              <option value="">{copy.discoveryDefaultOrigin}</option>
              {knownHosts.map((host) => (
                <option key={host} value={host}>
                  {host}
                </option>
              ))}
            </select>
          )}
          <button
            class="btn"
            type="button"
            disabled={scanning}
            onClick={handleScanOrigin}
          >
            {scanning ? <span class="spinner" /> : <Icon name="search" />}
            {scanning ? copy.discoveryScanning : copy.discoveryScanButton}
          </button>
        </div>
      </div>
      {scanError && (
        <div class="notice err" role="status">
          {copy.discoveryFailed}
        </div>
      )}
      {report && report.discovered_files.length === 0 && !scanError && (
        <div class="notice" role="status">
          {copy.discoveryNoneFound}
        </div>
      )}
      {report && report.discovered_files.length > 0 && !scanError && (
        <div class="discovery-box" role="status">
          <div class="discovery-tags">
            <strong>{copy.discoveryFoundLabel}</strong>
            {report.scanned_host && (
              <span class="badge">
                {copy.discoveryScopedBadge.replace("{host}", report.scanned_host)}
              </span>
            )}
            {report.discovered_files.map((filePath) => (
              <code key={filePath}>{filePath}</code>
            ))}
          </div>
          {pendingRoutes.length > 0 && (
            <div class="discovery-row">
              <div>
                <div>{copy.discoveryMissingRoutesDesc}</div>
                <div class="discovery-tags">
                  {pendingRoutes.map((routePath) => (
                    <code key={routePath}>{routePath}</code>
                  ))}
                </div>
              </div>
              <button
                type="button"
                class="btn"
                onClick={() => onExemptPaths(pendingRoutes, report.scanned_host)}
              >
                <Icon name="plus" />
                {copy.discoveryExemptButton.replace(
                  "{count}",
                  String(pendingRoutes.length),
                )}
              </button>
            </div>
          )}
          {pendingConflicts.length > 0 && (
            <div class="discovery-row">
              <div>
                <div>{copy.discoveryConflictsDesc}</div>
                <ul class="discovery-conflicts">
                  {pendingConflicts.map((conflict) => (
                    <li key={`${conflict.field}-${conflict.source_hint}`}>
                      {copy.discoveryConflictItem
                        .replace("{source}", conflict.source_hint)
                        .replace(
                          "{robots}",
                          actionLabels[conflict.robots_action],
                        )
                        .replace(
                          "{gateway}",
                          actionLabels[bots[conflict.field]],
                        )}
                    </li>
                  ))}
                </ul>
              </div>
              <button
                type="button"
                class="btn"
                onClick={() =>
                  onChangeBots(alignBotsWithConflicts(bots, pendingConflicts))
                }
              >
                <Icon name="check" />
                {copy.discoveryAlignBotsButton}
              </button>
            </div>
          )}
          {pendingRoutes.length === 0 && pendingConflicts.length === 0 && (
            <div class="notice ok">{copy.discoveryAligned}</div>
          )}
        </div>
      )}
    </>
  );
}
