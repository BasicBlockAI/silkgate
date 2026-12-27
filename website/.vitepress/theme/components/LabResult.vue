<script setup lang="ts">
import { computed } from "vue";
import type { PlaygroundLocaleCopy } from "../data/playgroundCopy";
import { retryDelay, type LabResponse } from "../data/labResult";

const props = defineProps<{
  copy: PlaygroundLocaleCopy;
  timing?: boolean;
  result?: LabResponse;
  pending: boolean;
  failed: boolean;
  sample: boolean;
}>();

const milliseconds = computed(() => Number(props.result?.elapsed ?? 0));
const scale = computed(() => Math.max(240, milliseconds.value * 1.1));
const retry = computed(() => {
  const delay = retryDelay(props.result);
  if (!delay) return;
  return /^\d+$/.test(delay) ? delay + props.copy.seconds : delay;
});
const verdict = computed(() => {
  switch (props.result?.status) {
    case 200: return props.copy.success;
    case 403: return props.copy.rejected;
    case 429: return props.copy.limitedStatus;
    default: return props.copy.response;
  }
});
function tone(status: number) {
  return status === 429 ? "warn" : status >= 400 ? "err" : "ok";
}
</script>

<template>
  <div class="result" role="status">
    <div class="sg-row">
      <span v-if="sample" class="badge badge-warn">{{ copy.sample }}</span>
      <span v-if="failed" class="err">{{ copy.error }}</span>
      <span v-else-if="pending || !result">{{ pending ? copy.pending : copy.ready }}</span>
      <template v-else>
        <strong v-if="!result.burst" :class="['badge', 'badge-' + tone(result.status)]">
          {{ result.status }} {{ verdict }}
        </strong>
        <strong class="latency">{{ result.elapsed }} {{ copy.ms }}</strong>
        <strong v-if="retry" class="badge badge-warn">{{ copy.retry }}: {{ retry }}</strong>
      </template>
    </div>
    <div v-if="timing" class="timing">
      <div class="sg-row">{{ copy.elapsed }}<span>{{ copy.threshold }}</span></div>
      <div class="scale">
        <i :class="milliseconds > 200 ? 'warn' : 'ok'" :style="{ width: milliseconds / scale * 100 + '%' }" />
        <b :style="{ left: 200 / scale * 100 + '%' }" />
      </div>
    </div>
    <div v-else-if="result?.burst || !result" class="pulses">
      <div v-for="(item, index) in result?.burst ?? Array(10).fill(null)" :key="index"
        :class="item ? tone(item.status) : 'empty'">
        <strong>{{ item?.status }}</strong>
        <i />
        <span>#{{ index + 1 }}</span>
      </div>
    </div>
  </div>
</template>

<style scoped>
.result { display: grid; align-content: center; flex: 1; background: var(--bg); padding: 22px; border-radius: 12px; border: 1px solid var(--border); color: var(--muted); }
.sg-row { font-size: 13px; }
.badge { padding: 5px 12px; font-size: 13px; }
.latency { font: 600 20px var(--mono); color: var(--fg); }
.timing { margin-top: 28px; }
.timing .sg-row { justify-content: space-between; }
.scale { position: relative; height: 32px; background: repeating-linear-gradient(90deg,var(--border-strong) 0 1px,transparent 1px 4.166%),var(--surface-alt); border-radius: 6px; margin-top: 18px; }
.scale i { display: block; height: 100%; background: currentColor; border-radius: 6px; transition: width .3s; }
.scale b { position: absolute; inset-block: -8px; border-left: 2px dashed var(--warn); }
.pulses { display: grid; grid-template-columns: repeat(10,minmax(0,1fr)); gap: clamp(4px,1.2vw,16px); align-items: end; margin-top: 18px; }
.pulses div { display: grid; text-align: center; gap: 6px; font: 600 13px var(--mono); }
.pulses span { color: var(--muted); font-size: 12px; }
.pulses i { height: 66px; border-radius: 5px; background: linear-gradient(currentColor,color-mix(in srgb,currentColor 28%,transparent)); }
.pulses :is(.warn,.err) i { height: 32px; }
.empty i { background: var(--surface-alt); }
@media (max-width: 540px) {
  .result { padding: 12px; }
  .pulses div, .pulses span { font-size: 11px; }
}
</style>
