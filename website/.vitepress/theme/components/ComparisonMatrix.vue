<script setup lang="ts">
import type { LandingLocaleCopy } from "../data/landingCopy";
const symbols = { ok: "✓", warn: "⚠", err: "✕" };
defineProps<{ copy: LandingLocaleCopy["comparison"] }>();
</script>

<template>
  <section id="comparison" class="sg-band" aria-labelledby="matrix-title">
    <div class="sg-eyebrow">{{ copy.eyebrow }}</div>
    <div class="sg-section-head"><h2 id="matrix-title">{{ copy.title }}</h2></div>
    <div class="magnitudes">
      <article v-for="metric in copy.metrics" :key="metric.title" class="card">
        <h3>{{ metric.title }}</h3>
        <div v-for="[name, value, note, width, tone] in metric.bars" :key="name">
          <div class="sg-row">{{ name }}<b :class="tone">{{ value }}</b></div>
          <div class="bar-track"><i :style="{ width: width + '%', background: 'var(--' + tone + '-dot)' }" /></div>
          <small>{{ note }}</small>
        </div>
      </article>
    </div>
    <div class="matrix">
      <table aria-labelledby="matrix-title" aria-describedby="matrix-note">
        <thead>
          <tr>
            <th v-for="column in copy.columns" :key="column" scope="col">{{ column }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="[dimension, ...cells] in copy.rows" :key="dimension">
            <th scope="row">{{ dimension }}</th>
            <td v-for="([tone, label], i) in cells" :key="i">
              <strong aria-hidden="true">{{ copy.columns[i + 1] }}</strong>
              <span :class="['badge', 'badge-' + tone]">
                <b :aria-label="copy.ratings[tone]">{{ symbols[tone] }}</b>{{ label }}
              </span>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p id="matrix-note">{{ copy.note }}</p>
  </section>
</template>

<style scoped>
.magnitudes { display: grid; grid-template-columns: repeat(3,minmax(0,1fr)); gap: 16px; margin-bottom: 22px; }
.magnitudes article { display: flex; flex-direction: column; gap: 16px; padding: clamp(16px,2vw,26px); }
.magnitudes h3 { font-size: 17px; }
.magnitudes .sg-row { justify-content: space-between; font-size: 13px; font-weight: 550; }
.magnitudes b { font: 600 14px var(--mono); }
.magnitudes small { font-size: 12px; color: var(--muted); }
.magnitudes .bar-track { margin: 7px 0 4px; height: 10px; }
.magnitudes i { border-radius: inherit; }
.badge { padding: 5px 9px; font-size: 12px; line-height: 1.4; }
.badge b { font-size: 14px; }
@media (max-width: 900px) { .magnitudes { grid-template-columns: 1fr; } }
.matrix { border: 1px solid var(--border-strong); border-radius: 18px; overflow: clip; }
table { text-align: start; width: 100%; table-layout: fixed; border-spacing: 0; background: var(--surface); }
th, td { padding: 12px; vertical-align: middle; line-height: 1.65; text-wrap: pretty; }
th { text-align: start; font-weight: 650; font-size: 13px; }
th:first-child { width: 15%; }
th:last-child { width: 22%; }
thead th { vertical-align: middle; background: var(--surface-alt); }
thead th:last-child { background: var(--ok); color: var(--surface); }
tbody :is(th, td) { border-top: 1px solid var(--border); }
td { color: var(--fg-secondary); }
td:last-child { color: var(--ok); background: color-mix(in srgb, var(--ok-bg) 40%, transparent); font-weight: 560; }
td strong { display: none; }
tbody tr:hover { background: var(--surface-alt); }
#matrix-note { color: var(--muted); margin-top: 14px; font-size: 13px; }
@media (min-width: 768px) {
  thead th { position: sticky; top: 0; z-index: 1; box-shadow: 0 1px var(--border); }
}
@media (min-width: 960px) {
  thead th { top: var(--vp-nav-height); }
}
@media (min-width: 768px) and (max-width: 1000px) {
  th,td { font-size: 13px; padding: 10px; }
}
@media (max-width: 767px) {
  .matrix { border: 0; border-radius: 0; }
  table, tr, tbody, tbody th { display: block; background: transparent; }
  thead { position: absolute; clip-path: inset(50%); width: 1px; height: 1px; overflow: hidden; }
  tbody tr { background: var(--surface); border: 1px solid var(--border-strong); border-radius: 14px; overflow: clip; }
  tbody tr + tr { margin-top: 16px; }
  tbody th:first-child { width: 100%; background: var(--surface-alt); border-top: 0; font-size: 17px; }
  td { display: grid; grid-template-columns: 38% minmax(0, 1fr); gap: 12px; align-items: baseline; }
  td strong { display: block; font-weight: 620; font-size: 12px; line-height: 1.5; }
  td:not(:last-child) strong { color: var(--muted); }
  th, td { padding: 8px 12px; }
}
</style>
