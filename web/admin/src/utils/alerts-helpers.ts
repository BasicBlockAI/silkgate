/**
 * Pure SMTP email provider presets and custom per-domain / per-path alert rule validation helpers.
 */

import type {
  AlertChannelTarget,
  CustomAlertRuleConfig,
  SmtpTlsMode,
} from "../api/client";
import { isValidCustomAlertRulePath } from "./field-validators";
import { canonicalizeRouteHostScope, isValidRouteHostPattern } from "./policy-helpers";

export const MAX_CUSTOM_ALERT_RULES = 32;

export type EmailProviderPresetId =
  | "qq"
  | "netease_163"
  | "exmail_qq"
  | "aliyun_qiye"
  | "feishu_mail"
  | "gmail";

export interface EmailProviderPresetSpec {
  readonly id: EmailProviderPresetId;
  readonly smtpHost: string;
  readonly smtpPort: number;
  readonly tls: SmtpTlsMode;
  readonly requiresAppAuthCode: boolean;
}

export const EMAIL_PROVIDER_PRESETS: readonly EmailProviderPresetSpec[] = [
  {
    id: "qq",
    smtpHost: "smtp.qq.com",
    smtpPort: 465,
    tls: "implicit_tls",
    requiresAppAuthCode: true,
  },
  {
    id: "netease_163",
    smtpHost: "smtp.163.com",
    smtpPort: 465,
    tls: "implicit_tls",
    requiresAppAuthCode: true,
  },
  {
    id: "exmail_qq",
    smtpHost: "smtp.exmail.qq.com",
    smtpPort: 465,
    tls: "implicit_tls",
    requiresAppAuthCode: false,
  },
  {
    id: "aliyun_qiye",
    smtpHost: "smtp.qiye.aliyun.com",
    smtpPort: 465,
    tls: "implicit_tls",
    requiresAppAuthCode: false,
  },
  {
    id: "feishu_mail",
    smtpHost: "smtp.feishu.cn",
    smtpPort: 465,
    tls: "implicit_tls",
    requiresAppAuthCode: true,
  },
  {
    id: "gmail",
    smtpHost: "smtp.gmail.com",
    smtpPort: 465,
    tls: "implicit_tls",
    requiresAppAuthCode: true,
  },
];

export function detectEmailProviderPreset(
  smtpHost: string,
  smtpPort: number,
  tls: SmtpTlsMode,
): EmailProviderPresetId | "custom" {
  const cleanHost = smtpHost.trim().replace(/\.+$/, "").toLowerCase();
  const matched = EMAIL_PROVIDER_PRESETS.find(
    (preset) =>
      preset.smtpHost === cleanHost &&
      preset.smtpPort === smtpPort &&
      preset.tls === tls,
  );
  return matched ? matched.id : "custom";
}

export function smtpHostNeedsAppAuthCodeHint(smtpHost: string): boolean {
  const cleanHost = smtpHost.trim().replace(/\.+$/, "").toLowerCase();
  return EMAIL_PROVIDER_PRESETS.some(
    (preset) => preset.smtpHost === cleanHost && preset.requiresAppAuthCode,
  );
}

export function defaultPortForSmtpTls(tls: SmtpTlsMode): number {
  switch (tls) {
    case "implicit_tls":
      return 465;
    case "starttls":
      return 587;
    case "none":
      return 25;
  }
}

export function createDefaultCustomAlertRule(defaultName = ""): CustomAlertRuleConfig {
  return {
    name: defaultName,
    enabled: true,
    signal: "api_abuse",
    host: "",
    path: "/api/*",
    window_secs: 60,
    threshold: 20,
    channels: "all",
  };
}

export function normalizeCustomAlertRule(rule: CustomAlertRuleConfig): CustomAlertRuleConfig {
  const rawHost = rule.host?.trim() ?? "";
  const cleanHost = rawHost
    ? (canonicalizeRouteHostScope(rawHost) ?? rawHost)
    : undefined;
  const cleanPath = rule.path?.trim() || undefined;
  const channels: AlertChannelTarget = rule.channels ?? "all";
  return {
    name: rule.name.trim(),
    enabled: rule.enabled ?? true,
    signal: rule.signal,
    ...(cleanHost ? { host: cleanHost } : {}),
    ...(cleanPath ? { path: cleanPath } : {}),
    window_secs: rule.window_secs === 300 ? 300 : 60,
    threshold: rule.threshold,
    ...(typeof rule.cooldown_secs === "number" && rule.cooldown_secs > 0
      ? { cooldown_secs: rule.cooldown_secs }
      : {}),
    channels,
  };
}

export interface CustomAlertRuleValidationIssue {
  readonly nameInvalid: boolean;
  readonly hostInvalid: boolean;
  readonly pathInvalid: boolean;
  readonly thresholdInvalid: boolean;
  readonly windowInvalid: boolean;
  readonly channelInactive: boolean;
}

export function validateCustomAlertRule(
  rule: CustomAlertRuleConfig,
  options: {
    readonly alertsEnabled: boolean;
    readonly hasActiveWebhook: boolean;
    readonly hasActiveEmail: boolean;
  },
): CustomAlertRuleValidationIssue {
  const trimmedName = rule.name.trim();
  const nameInvalid =
    trimmedName.length === 0 ||
    Array.from(trimmedName).length > 80 ||
    /[\x00-\x1f\x7f]/.test(trimmedName);
  const rawHost = rule.host?.trim() ?? "";
  const hostInvalid = rawHost.length > 0 && !isValidRouteHostPattern(rawHost);
  const pathInvalid = !isValidCustomAlertRulePath(rule.path);
  const thresholdInvalid =
    !Number.isInteger(rule.threshold) ||
    rule.threshold < 1 ||
    rule.threshold > 1_000_000;
  const windowInvalid = rule.window_secs !== 60 && rule.window_secs !== 300;
  const ruleEnabled = rule.enabled ?? true;
  const channels = rule.channels ?? "all";
  let channelInactive = false;
  if (options.alertsEnabled && ruleEnabled) {
    if (channels === "webhook" && !options.hasActiveWebhook) {
      channelInactive = true;
    } else if (channels === "email" && !options.hasActiveEmail) {
      channelInactive = true;
    } else if (
      channels === "all" &&
      !options.hasActiveWebhook &&
      !options.hasActiveEmail
    ) {
      channelInactive = true;
    }
  }
  return {
    nameInvalid,
    hostInvalid,
    pathInvalid,
    thresholdInvalid,
    windowInvalid,
    channelInactive,
  };
}

export function hasCustomAlertRuleIssue(issue: CustomAlertRuleValidationIssue): boolean {
  return (
    issue.nameInvalid ||
    issue.hostInvalid ||
    issue.pathInvalid ||
    issue.thresholdInvalid ||
    issue.windowInvalid ||
    issue.channelInactive
  );
}
