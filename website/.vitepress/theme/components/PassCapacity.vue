<script setup lang="ts">
import { computed, ref } from "vue";
import type { LandingLocaleCopy } from "../data/landingCopy";

defineProps<{ copy: LandingLocaleCopy["engine"] }>();

const checksPerSecond = ref(100_000);
const nanosecondsPerCheck = 100;
const cpuMs = computed(() => checksPerSecond.value * nanosecondsPerCheck / 1_000_000);
const share = computed(() => (cpuMs.value / 1_000) * 100);
</script>

<template>
  <div class="capacity">
    <div class="selector">
      <strong id="capacity-label">{{ copy.rates }}</strong>
      <div role="group" aria-labelledby="capacity-label" class="seg-group">
        <button v-for="rate in [100_000, 500_000, 1_000_000]" :key="rate" type="button"
          class="seg-btn" :aria-pressed="checksPerSecond === rate" @click="checksPerSecond = rate">
          {{ rate.toLocaleString("en-US") }}
        </button>
      </div>
    </div>
    <output aria-live="polite">
      <span><b>~{{ share }}%</b>{{ copy.core }}</span>
      <span><b>{{ copy.milliseconds.replace("{value}", String(cpuMs)) }}</b>{{ copy.duration }}</span>
    </output>
    <div class="meter" aria-hidden="true">
      <i v-for="tick in 100" :key="tick" :class="{ used: tick <= share }" />
    </div>
    <small>{{ copy.note }}</small>
  </div>
</template>

<style scoped>
.capacity {
  margin-top: auto;
  color: var(--fg-secondary);
  font-size: 13px;
}
.selector, output { display: flex; gap: 12px; align-items: center; justify-content: space-between; flex-wrap: wrap; }
.seg-btn { font: 550 12px var(--mono); padding: 8px; }
.capacity .seg-btn[aria-pressed="true"] { background: var(--ok); color: var(--surface); }
output { margin: 16px 0 12px; }
output span:last-child { text-align: end; }
output b { font-size: clamp(26px, 3vw, 40px); display: block; font-weight: 650; letter-spacing: -.045em; line-height: 1.3; color: var(--fg); }
output span:first-child b { color: var(--ok); }
.meter { display: grid; grid-template-columns: repeat(100, 1fr); gap: 2px; height: 38px; }
i { background: var(--border-strong); border-radius: 4px; }
.used { background: var(--ok); box-shadow: 0 0 10px var(--ok-dot); }
small { display: block; color: var(--muted); margin-top: 16px; font-size: 12px; }
@media (max-width: 600px) {
  .meter { gap: 1px; }
  .seg-group { width: 100%; }
  .seg-btn { flex: 1; padding-inline: 3px; font-size: 11px; }
  output { font-size: 12px; }
}
</style>
