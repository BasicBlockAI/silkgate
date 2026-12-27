import { ref } from "vue";

export interface LabResponse {
  status: number;
  elapsed?: string;
  retry?: string | null;
  burst?: { status: number; retry: string | null }[];
}

export function useResult() {
  const result = ref<LabResponse>();
  const pending = ref(false);
  const failed = ref(false);
  async function run(action: () => Promise<LabResponse>) {
    if (pending.value) return;
    pending.value = true;
    result.value = undefined;
    failed.value = false;
    try {
      result.value = await action();
    } catch {
      failed.value = true;
    } finally {
      pending.value = false;
    }
  }
  return { result, pending, failed, run };
}

export function response(res: Response, started: number): LabResponse {
  return {
    status: res.status,
    elapsed: (performance.now() - started).toFixed(1),
    retry: res.headers.get("retry-after"),
  };
}

export function retryDelay(result?: LabResponse): string | undefined {
  if (!result) return;
  return result.burst?.findLast(item => item.status === 429 && item.retry)?.retry
    ?? (result.status === 429 ? result.retry : undefined) ?? undefined;
}
