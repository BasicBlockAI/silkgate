export const SESSION_RATES = [10, 30, 120, 600] as const;
export const ENTRIES = ["observe", "silent", "checkbox"] as const;
export const GEARS = ["observe", "balanced", "strict", "lockdown"] as const;
export const SWITCHES = ["strictIp", "cloudStepUp", "blockAiTraining"] as const;

export interface Posture {
  entry: typeof ENTRIES[number];
  sessionRpm: typeof SESSION_RATES[number];
  strictIp: boolean;
  cloudStepUp: boolean;
  blockAiTraining: boolean;
}
const balanced: Posture = {
  entry: "silent", sessionRpm: 120, strictIp: false, cloudStepUp: true, blockAiTraining: true,
};

export const POSTURES: Record<typeof GEARS[number], Readonly<Posture>> = {
  observe: { ...balanced, entry: "observe" },
  balanced,
  strict: { ...balanced, entry: "checkbox", sessionRpm: 30 },
  lockdown: { ...balanced, entry: "checkbox", sessionRpm: 10, strictIp: true },
};

// One minute of illustrative requests. Cloud visitors are distinct from failed crawler checks.
export const TRAFFIC = {
  people: 20, perPerson: 18, mobile: 6, copied: 1200, pool: 240,
  search: 60, spoofed: 800, training: 160, cloud: 20,
} as const;

function split(allowed: number, gated = 0, blocked = 0) {
  return { allowed, gated, blocked, total: allowed + gated + blocked };
}

export function simulatePosture(policy: Posture) {
  const { people, perPerson, mobile, copied, pool, search, spoofed, training, cloud } = TRAFFIC;
  const observing = policy.entry === "observe";
  const bound = !observing && policy.strictIp;
  const cap = observing ? Infinity : policy.sessionRpm;
  const officePass = Math.min(perPerson, cap) * people;
  const poolPass = Math.min(pool, cap);
  const cloudCheck = policy.entry === "checkbox" || (!observing && policy.cloudStepUp);
  const trainingBlocked = !observing && policy.blockAiTraining;
  const lanes = {
    office: split(officePass, people * perPerson - officePass),
    mobile: bound ? split(mobile - 1, 1) : split(mobile),
    copied: observing ? split(copied) : split(0, 0, copied),
    pool: bound ? split(0, 0, pool) : split(poolPass, pool - poolPass),
    crawlers: split(
      search + (observing ? spoofed : 0) + (trainingBlocked ? 0 : training) + (cloudCheck ? 0 : cloud),
      cloudCheck ? cloud : 0,
      (observing ? 0 : spoofed) + (trainingBlocked ? training : 0),
    ),
  };
  const incoming = Object.values(lanes).reduce((sum, lane) => sum + lane.total, 0);
  const stopped = lanes.copied.blocked + lanes.pool.blocked + lanes.pool.gated + lanes.crawlers.blocked;
  return {
    lanes, observing, cloudCheck, trainingBlocked,
    clicks: policy.entry === "checkbox" ? 1 : 0,
    scores: {
      office: Math.round(100 * officePass / lanes.office.total),
      abuse: Math.round(100 * stopped / (copied + pool + spoofed + training)),
      saved: Math.round(100 * stopped / incoming),
    },
    stopped, incoming,
  };
}

export function postureToml(policy: Posture): string {
  const observing = policy.entry === "observe";
  return `[security]
protection_mode = "${observing ? "observe" : "enforce"}"
strict_ip_binding = ${policy.strictIp}

[geoip]
escalate_datacenter_asn = ${policy.cloudStepUp}

[bots]
seo_engines = "allow"
spoofed_bots = "deny"
ai_training = "${policy.blockAiTraining ? "deny" : "allow"}"

[[routes]]
pattern = "/api/checkout"
level = "${observing ? "silent" : policy.entry}"
session_rpm = ${policy.sessionRpm}
require_dynamic_sig = true`;
}
