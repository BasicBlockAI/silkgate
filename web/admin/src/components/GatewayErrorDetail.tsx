import type { AdminLocaleMessages } from "../i18n/types";
import { formatGatewayErrorDetail } from "../utils/error-messages";

export function GatewayErrorDetail({ raw, messages }: { raw: string; messages: AdminLocaleMessages }) {
  const detail = formatGatewayErrorDetail(raw, messages);
  if (detail === raw.trim()) return <code>{detail}</code>;
  return (
    <>
      <p>{detail}</p>
      <details>
        <summary>{messages.ui.errorDetail}</summary>
        <code>{raw}</code>
      </details>
    </>
  );
}
