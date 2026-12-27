<script setup lang="ts">
import { computed } from "vue";
import { ARCHITECTURE_COPY, type FeatureId } from "../data/architectureCopy";
import type { SiteLocale } from "../data/landingCopy";

const props = defineProps<{ id: FeatureId; locale: SiteLocale }>();
const labels = computed(() => ARCHITECTURE_COPY[props.locale].figures);
const sealPattern = [2, 4, 7, 3, 8, 6, 5, 8, 4, 9, 3, 6, 7, 5, 8, 4];
const trajectory = [[14, 90], [70, 61], [141, 66], [208, 79], [263, 67], [300, 43], [322, 32], [337, 28], [348, 27]];
</script>

<template>
  <div class="figure" :class="id">
    <template v-if="id === 'wasm-vm'">
      <div class="caption">{{ labels.vm }} <b>{{ labels.integrity }}</b></div>
      <div class="signals">
        <div class="contexts">
          <span v-for="context in labels.contexts" :key="context">
            {{ context }}
            <svg viewBox="0 0 75 22" fill="none" aria-hidden="true">
              <path d="M0 12h10l4-5 6 11 6-16 6 10h10l5-5 6 10 5-9 5 4h12" stroke="currentColor" stroke-width="1.8"/>
            </svg>
          </span>
        </div>
        <svg viewBox="0 0 80 80" preserveAspectRatio="none" fill="none" aria-hidden="true">
          <path d="M0 16H18C40 16 40 40 60 40H80M0 64H18C40 64 40 40 60 40" stroke="currentColor" stroke-width="1.5"/>
          <circle cx="60" cy="40" r="3" fill="currentColor"/>
        </svg>
        <div class="envelope" aria-hidden="true">
          <i v-for="(value, i) in sealPattern" :key="i" :style="{ opacity: value / 10 }" />
        </div>
        <div class="seal-label">{{ labels.sealSource }} <br/>{{ labels.seal }}</div>
      </div>
    </template>

    <template v-else-if="id === 'kinematics'">
      <div class="caption">{{ labels.motion }} <b>{{ labels.keyboard }}</b></div>
      <svg class="plot" viewBox="0 0 420 105" fill="none" aria-hidden="true">
        <path d="M14 90C118 22 178 105 255 70C308 46 310 25 380 27" stroke="var(--ok)" stroke-width="2"/>
        <circle v-for="[x,y] in trajectory" :key="x" :cx="x" :cy="y" r="4" fill="var(--surface)" stroke="var(--ok)" stroke-width="2"/>
        <rect x="361" y="6" width="42" height="42" rx="11" stroke="var(--ok)" fill="var(--ok-bg)" stroke-width="1.6"/>
        <path d="m371 27 8 8 14-16" stroke="var(--ok)" stroke-width="3" stroke-linecap="round"/>
        <path d="M277 41l7 26 5-11 12-3Z" stroke="var(--surface)" fill="var(--fg)" stroke-width="2"/>
      </svg>
      <div class="motion-time">
        <b>{{ labels.motionGate }}</b>
        <span>{{ labels.reach }}</span>
        <span>{{ labels.background }}</span>
      </div>
    </template>

    <template v-else>
      <div class="caption">{{ labels.pressure }} <b>{{ labels.controller }}</b></div>
      <svg class="plot" viewBox="0 0 420 92" fill="none" aria-hidden="true">
        <path d="M175 0h140v92H175z" fill="var(--warn-dot)" opacity=".09"/>
        <path d="M175 0v92M315 0v92" stroke="var(--warn)" stroke-dasharray="3 5" opacity=".75"/>
        <path d="M0 74 Q80 78 165 69T320 68T420 70" stroke="var(--accent)" stroke-dasharray="5 4" stroke-width="2"/>
        <path d="M0 69 15 72 37 65 50 68 73 65 86 71 106 59 126 64 140 45 151 50 170 24 181 35 195 12 215 24 242 16 253 27 274 19 288 46 298 43 312 60 328 57 349 69 365 64 393 74 420 65" stroke="var(--ok)" stroke-width="2.6" stroke-linejoin="round"/>
        <circle cx="195" cy="12" r="4" fill="var(--warn)" />
      </svg>
      <div class="legend"><span>{{ labels.recent }}</span><span>{{ labels.baseline }}</span><span>{{ labels.surge }}</span></div>
    </template>
  </div>
</template>

<style scoped>
.figure {
  background: radial-gradient(circle, color-mix(in srgb, var(--muted) 21%, transparent) .75px,transparent .95px) 0 0/14px 14px, var(--bg);
  border-radius: 12px;
  min-height: 194px;
  padding: clamp(14px, 2vw, 24px);
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  color: var(--fg-secondary);
  font-size: 13px;
}
.caption, .signals, .contexts span, .legend {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.caption { font-weight: 600; flex-wrap: wrap; }
.caption b, .contexts, .seal-label { color: var(--accent); font: 550 12px/1.5 var(--mono); }
.plot { display: block; margin: auto; width: 100%; max-height: 110px; }
.signals { margin: auto 0; gap: 0; }
.contexts { display: grid; gap: 12px; flex: 1; color: var(--fg); }
.contexts span { background: var(--surface); padding: 8px 12px; border: 1px solid var(--border-strong); border-radius: 8px; }
.contexts svg { width: 45%; color: var(--accent); }
.signals > svg { width: 20%; height: 82px; color: var(--ok); }
.envelope { width: 19%; max-width: 88px; aspect-ratio: 1; display: grid; grid-template-columns: repeat(4,1fr); gap: 3px; }
.envelope i { background: var(--ok); border-radius: 2px; }
.seal-label { color: var(--fg-secondary); margin-left: 12px; max-width: 85px; }
.motion-time { display: grid; font: 12px/1.7 var(--mono); gap: 7px; }
.motion-time span::after { content: ""; display: block; height: 6px; border-radius: 4px; background: var(--accent); }
.motion-time span:last-child::after { width: 68%; background: var(--ok-dot); }
.legend { justify-content: center; gap: 14px; font-size: 12px; }
.legend span::before { content: ""; display: inline-block; width: 12px; height: 3px; vertical-align: middle; margin-right: 5px; background: var(--ok); }
.legend span:nth-child(2)::before { background: var(--accent); }
.legend span:last-child::before { background: var(--warn-dot); }
@media (max-width: 560px), (min-width: 761px) and (max-width: 1050px) {
  .figure { font-size: 12px; min-height: 158px; }
  .contexts span { padding: 6px; }
  .seal-label { font-size: 11px; max-width: 62px; margin-left: 7px; }
  .contexts svg { width: 32px; }
  .legend { font-size: 11px; gap: 8px; flex-wrap: wrap; }
  .caption b { font-size: 11px; }
}
</style>
