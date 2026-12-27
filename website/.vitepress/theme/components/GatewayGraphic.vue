<script setup lang="ts">
import type { ScenarioId } from "../data/landingCopy";
import SiteIcon from "./SiteIcon.vue";

defineProps<{ source: ScenarioId; blocked: boolean }>();

const traces = [
  "M-10 19H86L151 84H208",
  "M-10 52H95L148 105H214",
  "M-10 72H54L76 94H102L129 121H217",
  "M-10 110H200",
  "M-10 148H102L124 126H219",
  "M-10 174H78L108 144H217",
  "M-10 206H99L144 161H225",
];
</script>

<template>
  <div class="sg-gateway" :class="{ blocked }" aria-hidden="true">
    <svg viewBox="0 0 600 220" fill="none">
      <defs>
        <linearGradient v-for="direction in ['inbound','outbound']" :key="direction"
          :id="direction" :class="direction" x1="0" x2="1" y1="0" y2="0">
          <stop stop-color="currentColor" stop-opacity="0"/>
          <stop offset=".5" stop-color="currentColor" stop-opacity=".85"/>
          <stop offset="1" stop-color="currentColor"/>
        </linearGradient>
        <linearGradient id="edge">
          <stop stop-color="#508baa"/><stop offset=".035" stop-color="#244364"/>
          <stop offset=".47" stop-color="#152b43"/><stop offset=".5" stop-color="#386780"/>
          <stop offset=".53" stop-color="#0f2139"/><stop offset=".95" stop-color="#112e45"/>
          <stop offset="1" stop-color="#367388"/>
        </linearGradient>
        <linearGradient id="glass" x2=".85" y2="1">
          <stop stop-color="#427792"/><stop offset=".46" stop-color="#11354c"/>
          <stop offset="1" stop-color="#0b1c32"/>
        </linearGradient>
        <linearGradient id="lid" x2=".75" y2="1">
          <stop stop-color="#68ffe3"/><stop offset=".4" stop-color="#16a992"/>
          <stop offset=".78" stop-color="#076259"/><stop offset="1" stop-color="#228c83"/>
        </linearGradient>
        <linearGradient id="rim">
          <stop stop-color="#62efd6"/><stop offset=".08" stop-color="#0c675f"/>
          <stop offset=".45" stop-color="#139980"/><stop offset=".5" stop-color="#77ffda"/>
          <stop offset=".56" stop-color="#0b6e63"/><stop offset=".94" stop-color="#0d514f"/>
          <stop offset="1" stop-color="#8affe9"/>
        </linearGradient>
        <pattern id="wafer" width="18" height="10" patternUnits="userSpaceOnUse">
          <path d="M0 5 9 0 18 5 9 10Z" stroke="#bafff6" stroke-opacity=".14" stroke-width=".7"/>
        </pattern>
        <path id="plate" d="M-97-6-11-52Q0-58 11-52L97-6Q108 0 97 6L11 52Q0 58-11 52L-97 6Q-108 0-97-6Z"/>
        <path id="sidewall" d="M-102.5 0V12Q-102.5 15-97 18L-11 64Q0 70 11 64L97 18Q102.5 15 102.5 12V0Z"/>
      </defs>
      <g v-for="right in [false, true]" :key="String(right)" :class="right ? 'outbound' : 'inbound'"
        :transform="right ? 'translate(600 0) scale(-1 1)' : ''">
        <g :opacity="blocked && right ? .27 : 1">
          <path v-for="path in traces" :key="path" :d="path" :stroke="right ? 'url(#outbound)' : 'url(#inbound)'" opacity=".55"/>
          <g v-for="(y, i) in [52, 94, 144, 174]" :key="y">
            <circle :cx="[95, 101, 120, 78][i]" :cy="y" r="3" stroke="currentColor" fill="var(--surface)"/>
          </g>
          <path d="M89 110H208" stroke="currentColor" stroke-width="2"/>
          <path class="packet" d="M89 110H208" stroke="currentColor" stroke-linecap="round" stroke-width="4"/>
          <path class="packet secondary" :d="traces[1]" stroke="currentColor" stroke-width="2"/>
        </g>
      </g>
      <g transform="translate(300 110)">
        <use href="#plate" transform="translate(0 39) scale(1.22)" stroke="var(--accent)" opacity=".38" stroke-dasharray="3 5"/>
        <g v-for="offset in [31, 5]" :key="offset" :transform="'translate(0 ' + offset + ')'">
          <use href="#sidewall" fill="url(#edge)" stroke="#5882a0"/>
          <use href="#plate" fill="url(#glass)" stroke="#81bae1" stroke-width="1.5"/>
          <use href="#plate" transform="scale(.91)" stroke="#59bcf8" opacity=".7"/>
          <g v-for="sign in [1,-1]" :key="sign" :transform="'scale(' + sign + ' 1)'">
            <path d="M22 52 53 35M58 32 64 29M70 26 76 23" stroke="#6fd9ff" stroke-width="2.4" stroke-linecap="round"/>
          </g>
        </g>
        <g transform="translate(0 -27)" class="sg-core">
          <use href="#sidewall" fill="url(#rim)" stroke="#37f4c9"/>
          <use href="#plate" fill="url(#lid)" stroke="#a6fff0" stroke-width="1.7"/>
          <use href="#plate" fill="url(#wafer)" stroke="#8cffe8" transform="scale(.91)" opacity=".8"/>
          <g transform="matrix(1.7 .87 -1.34 1.04 -5 -35)" stroke="#effffb" stroke-linecap="round">
            <path d="M9 26V15a9 9 0 0 1 18 0v11" stroke-width="3.8"/>
            <path d="M15 31c-1-6 10-7 4-11q-4-3 1-7" stroke-width="2.8"/>
          </g>
        </g>
      </g>
    </svg>
    <span class="port inbound"><SiteIcon :name="source" /></span>
    <span class="port outbound"><SiteIcon :name="blocked ? 'denied' : 'origin'" /></span>
  </div>
</template>

<style scoped>
.sg-gateway {
  position: relative;
  background: radial-gradient(ellipse at center, color-mix(in srgb,var(--ok-dot) 15%,transparent), transparent 66%);
}
.sg-gateway > svg { display: block; width: 100%; }
.sg-core { filter: drop-shadow(0 5px 10px #1bfcc36b); }
.inbound { color: var(--accent); }
.outbound { color: var(--ok); }
.blocked .outbound { color: var(--err); }
.port {
  position: absolute;
  top: 50%;
  width: 9%;
  aspect-ratio: 1;
  border: 1px solid color-mix(in srgb,currentColor 70%,var(--border));
  border-radius: 24%;
  display: grid;
  place-items: center;
  background: color-mix(in srgb,currentColor 9%,var(--surface));
  box-shadow: 0 0 20px color-mix(in srgb,currentColor 16%,transparent), inset 0 0 0 4px var(--surface);
  transform: translateY(-50%);
}
.port svg { width: 50%; height: auto; }
.port.inbound { left: 10.4%; }
.port.outbound { right: 10.4%; }
.packet { stroke-dasharray: 11 240; filter: drop-shadow(0 0 4px currentColor); }
@media (prefers-reduced-motion: no-preference) {
  .packet { animation: transit 2.8s linear infinite; }
  .packet.secondary { animation-delay: -1.5s; }
  .outbound .packet { animation-direction: reverse; }
  .blocked .outbound .packet { display: none; }
}
@keyframes transit { to { stroke-dashoffset: -251; } }
</style>
