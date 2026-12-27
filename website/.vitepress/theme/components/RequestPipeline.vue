<script setup lang="ts">
import { computed, ref } from "vue";
import type { LandingLocaleCopy, ScenarioId } from "../data/landingCopy";
import { navigateTabs } from "../../../../web/admin/src/utils/tabs";
import GatewayGraphic from "./GatewayGraphic.vue";
import SiteIcon from "./SiteIcon.vue";

const props = defineProps<{ copy: LandingLocaleCopy }>();
const selected = ref<ScenarioId>("browser");
const flow = computed(() => props.copy.flows.find(({ id }) => selected.value === id)!);
const blocked = computed(() => flow.value.status !== "200");
</script>

<template>
  <section class="pipeline" :aria-label="copy.pipeline">
    <div class="pipeline-head">
      <h2>
        <SiteIcon name="pipeline" />{{ copy.pipeline }}
        <code>{{ copy.timings }} · {{ flow.request }}</code>
      </h2>
      <span :key="flow.id" class="decision" :class="{ blocked }">
        <SiteIcon :name="blocked ? 'denied' : 'check'" />
        {{ flow.status }} {{ flow.result }}
      </span>
    </div>
    <div role="tablist" :aria-label="copy.scenarios" @keydown="navigateTabs">
      <button v-for="item in copy.flows" :key="item.id" role="tab" type="button"
        :id="'flow-' + item.id" aria-controls="pipeline-trace" :aria-label="item.name" :title="item.name"
        :tabindex="selected === item.id ? 0 : -1" :aria-selected="selected === item.id"
        @click="selected = item.id">
        <SiteIcon :name="item.id" />{{ item.label }}
      </button>
    </div>
    <div role="tabpanel" id="pipeline-trace" :aria-labelledby="'flow-' + flow.id" tabindex="0">
      <GatewayGraphic :source="flow.id" :blocked="blocked" />
      <div :key="flow.id" class="trace" :class="{ blocked }">
        <div v-for="([title, value], index) in flow.stages" :key="title" :style="{ '--stage': index }">
          <strong>{{ title }}</strong>
          <span>{{ value }}</span>
        </div>
      </div>
      <div class="request-note" aria-live="polite" aria-atomic="true">
        <span class="visually-hidden">{{ flow.name }} · {{ flow.request }} · {{ flow.status }} {{ flow.result }}. </span>
        <div><strong>{{ copy.outcome }}</strong>{{ flow.detail }}</div>
        <div class="cost"><strong>{{ flow.measure }}</strong><b>{{ flow.cost }}</b></div>
      </div>
    </div>
  </section>
</template>

<style scoped>
.pipeline {
  --inset: clamp(16px, 1.7vw, 26px);
  position: relative;
  min-width: 0;
  border: 1px solid var(--border-strong);
  border-radius: 20px;
  background: linear-gradient(135deg, color-mix(in srgb,var(--accent) 4%,transparent), transparent 65%), var(--surface);
  box-shadow: var(--shadow-dock);
}
.pipeline-head, .pipeline h2, .decision, [role="tab"] {
  display: flex;
  align-items: center;
  gap: 8px;
}
.pipeline-head { justify-content: space-between; padding: 18px var(--inset) 14px; }
.pipeline h2 { font-size: 15px; font-weight: 650; letter-spacing: -.02em; }
.pipeline h2 svg { color: var(--ok); width: 20px; height: 20px; }
.pipeline h2 code { margin-left: 4px; font: 12px var(--mono); color: var(--muted); }
.decision {
  border-radius: 20px;
  font-size: 12px;
  font-weight: 630;
  gap: 5px;
  padding: 4px 11px;
  color: var(--ok);
  background: var(--ok-bg);
  border: 1px solid color-mix(in srgb, currentColor 30%, transparent);
}
.decision svg { width: 14px; height: 14px; stroke-width: 2.6; }
.decision.blocked { color: var(--err); background: var(--err-bg); }
[role="tablist"] {
  margin-inline: var(--inset);
  background: color-mix(in srgb,var(--bg) 80%,var(--surface-alt));
  display: flex;
  border: 1px solid var(--border);
  padding: 4px;
  border-radius: 11px;
  gap: 3px;
}
.pipeline [role="tab"] {
  justify-content: center;
  flex: 1 1 auto;
  font-size: 13px;
  font-weight: 550;
  color: var(--muted);
  padding: 8px 4px;
  border-radius: 7px;
}
.pipeline [role="tab"]:hover { color: var(--fg); background: var(--surface-hover); }
.pipeline [role="tab"][aria-selected="true"] {
  background: var(--surface-alt);
  box-shadow: 0 0 0 1px var(--border-strong), var(--shadow-sm);
  color: var(--fg);
}
.pipeline [aria-selected="true"] svg { color: var(--ok); }
#pipeline-trace {
  background: radial-gradient(circle, color-mix(in srgb, var(--muted) 18%, transparent) .8px, transparent .95px) center 6px/15px 15px;
  margin-top: 8px;
  border-radius: 0 0 20px 20px;
}
.trace {
  display: grid;
  grid-template-columns: 30% 40% 30%;
  text-align: center;
  background: linear-gradient(transparent,var(--surface) 65%);
  padding-bottom: 16px;
}
.trace div {
  display: grid;
  position: relative;
  gap: 2px;
  padding-top: 12px;
  font-size: 13px;
  color: var(--ok);
}
.trace div:first-child { color: var(--accent); }
.blocked div:last-child { color: var(--err); }
.trace div::before {
  content: "";
  position: absolute;
  top: -5px;
  left: calc(50% - 4px);
  width: 8px;
  height: 8px;
  background: currentColor;
  border-radius: 50%;
  box-shadow: 0 0 0 4px color-mix(in srgb, currentColor 14%, transparent);
}
.trace div + div::after {
  content: "";
  position: absolute;
  top: -2px;
  right: calc(50% + 12px);
  width: calc(87.5% - 24px);
  height: 1px;
  background: linear-gradient(90deg,var(--border-strong),currentColor);
}
.trace div:last-child::after { width: calc(116.67% - 24px); }
.trace strong { color: var(--fg); font-weight: 600; }
.trace span { font: 550 12px/1.5 var(--mono); }
.request-note {
  display: grid;
  grid-template-columns: minmax(0,1fr) auto;
  align-items: center;
  background: var(--surface);
  border-top: 1px solid var(--border);
  border-radius: 0 0 20px 20px;
  padding: 16px var(--inset);
  gap: var(--inset);
  min-height: 106px;
  color: var(--fg-secondary);
  font-size: 13px;
  text-wrap: pretty;
}
.request-note strong {
  display: block;
  margin-bottom: 4px;
  color: var(--muted);
  font-size: 12px;
  font-weight: 600;
}
.cost { min-width: 136px; padding-left: var(--inset); border-left: 1px solid var(--border); }
.cost b { font-size: 25px; color: var(--ok); line-height: 1.25; letter-spacing: -.04em; white-space: nowrap; }
.blocked + .request-note b { color: var(--err); }
@media (prefers-reduced-motion: no-preference) {
  .trace div, .decision { animation: check-in .36s ease-out both; animation-delay: calc(var(--stage, 3) * .16s); }
}
@keyframes check-in { from { transform: translateY(4px); } }
@media (max-width: 620px), (min-width: 960px) and (max-width: 1119px) {
  .pipeline h2 code { display: none; }
}
@media (max-width: 560px), (min-width: 960px) and (max-width: 1099px) {
  .pipeline { --inset: 10px; }
  .pipeline-head { padding: 14px; }
  .pipeline h2 { font-size: 14px; }

  .pipeline [role="tab"] { flex-direction: column; font-size: 11px; gap: 4px; padding: 6px 2px; }
  .trace { padding-bottom: 11px; }
  .trace div, .trace span { font-size: 11px; }
  .request-note { font-size: 12px; padding: 12px; }
  .request-note strong { font-size: 11px; }
  .cost { min-width: 94px; max-width: 105px; }
  .cost b { font-size: 21px; }
}
@media (max-width: 360px) {
  .pipeline-head { padding-inline: var(--inset); gap: 4px; }
  .decision { padding-inline: 8px; }
  .pipeline [role="tablist"] { display: grid; grid-template-columns: repeat(2, 1fr); }
  .pipeline [role="tab"] { flex-direction: row; }
}
</style>
