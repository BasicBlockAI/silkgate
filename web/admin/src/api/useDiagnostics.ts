import { useMemo, useState } from "preact/hooks";
import type { AdminConfigResponse } from "./client";
import { collectActiveDiagnostics, type Diagnostic } from "../utils/diagnostics-helpers";

const dismissalKey = (id: Diagnostic["id"]) => `sg_diag_dismissed_${id}`;

function isDismissed(id: Diagnostic["id"]) {
  try {
    return sessionStorage.getItem(dismissalKey(id)) === "1";
  } catch {
    return false;
  }
}

export function useDiagnostics(config: AdminConfigResponse | undefined) {
  const [dismissed, setDismissed] = useState<Diagnostic["id"][]>([]);
  const alerts = useMemo(() => {
    if (!config) return [];
    return collectActiveDiagnostics(config).filter(({ id }) => !dismissed.includes(id) && !isDismissed(id));
  }, [config, dismissed]);

  function dismiss(id: Diagnostic["id"]) {
    setDismissed((previous) => [...previous, id]);
    try {
      sessionStorage.setItem(dismissalKey(id), "1");
    } catch {
      // Keep the dismissal in memory when browser storage is unavailable.
    }
  }

  return { alerts, dismiss };
}
