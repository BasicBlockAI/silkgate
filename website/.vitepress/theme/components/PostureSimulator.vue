<script setup lang="ts">
import { computed, ref } from "vue";
import { siteLinks, type SiteLocale } from "../data/landingCopy";
import { PLAYGROUND_COPY } from "../data/playgroundCopy";
import {
  ENTRIES, GEARS, POSTURES, SESSION_RATES, SWITCHES, postureToml, simulatePosture, type Posture,
} from "../data/postureSimulator";
import SiteIcon from "./SiteIcon.vue";
import CopyButton from "./CopyButton.vue";
import TrafficBar from "./TrafficBar.vue";

const props = defineProps<{ locale: SiteLocale }>();
const t = computed(() => PLAYGROUND_COPY[props.locale]);
const policy = ref<Posture>({ ...POSTURES.balanced });
const active = computed(() => GEARS.find(gear =>
  (Object.keys(policy.value) as (keyof Posture)[]).every(key => policy.value[key] === POSTURES[gear][key])));
const model = computed(() => simulatePosture(policy.value));
const snippet = computed(() => postureToml(policy.value));
const icons = { office: "browser", mobile: "pipeline", copied: "cookie", pool: "layers", crawlers: "scraper" } as const;
const scoreNotes = computed(() => {
  const { observing, stopped, incoming, clicks } = model.value;
  const copy = t.value;
  return {
    office: [copy.clicks[clicks], copy.independent].join(" · "),
    abuse: observing ? copy.shadow : copy.edge,
    saved: copy.savings.replace("{n}", String(stopped)).replace("{total}", String(incoming)),
  };
});
const outcomes = computed(() => {
  const { observing, lanes } = model.value;
  const copy = t.value;
  const cap = policy.value.sessionRpm;
  return {
    office: [lanes.office.gated ? copy.limited : copy.pass, lanes.office.gated ? copy.officeSlow
      : !observing && cap < lanes.office.total ? copy.officePass.replace("{cap}", String(cap)) : copy.officeFree],
    mobile: [lanes.mobile.gated ? copy.check : copy.pass, lanes.mobile.gated ? copy.mobileBound : copy.mobilePass],
    copied: [observing ? copy.observed : copy.denied, observing ? copy.copiedLog : copy.copiedBlock],
    pool: [lanes.pool.blocked ? copy.denied : lanes.pool.gated ? copy.limited : copy.pass,
      lanes.pool.blocked ? copy.poolBound : lanes.pool.gated ? copy.poolLimit.replace("{cap}", String(cap)) : copy.poolPass],
    crawlers: [observing ? copy.observed : copy.mixed],
  };
});
const botResults = computed(() => [
  200, model.value.observing ? 200 : 403, model.value.trainingBlocked ? 403 : 200,
  model.value.observing ? 200 : model.value.cloudCheck ? t.value.click : t.value.silent,
]);
function percent(value: number, total: number) {
  const share = 100 * value / total;
  return (Number.isInteger(share * 2) ? share : Math.round(share)) + "%";
}
</script>

<template>
  <section class="simulator" aria-labelledby="simulator-title">
    <div class="card-head-row">
      <h2 id="simulator-title">{{ t.simulator }}</h2>
      <a class="link-btn" href="#live-lab">{{ t.jump }} ↓</a>
    </div>
    <div class="gears">
      <button v-for="gear in GEARS" :key="gear" :aria-pressed="active === gear" type="button"
        @click="policy = { ...POSTURES[gear] }">
        <strong>{{ t.gears[gear][0] }}</strong>
        <span>{{ t.gears[gear][1] }}</span>
      </button>
    </div>
    <div class="scoreboard" aria-live="polite" aria-atomic="true">
      <div v-for="(score, key) in model.scores" :key="key">
        <h3>{{ t.scores[key] }}</h3>
        <b>{{ score }}%</b>
        <div class="bar-track"><i :style="{ width: score + '%' }" /></div>
        <span>{{ scoreNotes[key] }}</span>
      </div>
    </div>
    <div class="sim-body">
      <div class="tuning card">
        <div class="card-head-row">
          <h3>{{ t.controls }}</h3>
          <span v-if="!active" class="badge badge-accent">{{ t.custom }}</span>
        </div>
        <strong>{{ t.entry }}</strong>
        <div class="seg-group" role="group" :aria-label="t.entry">
          <button v-for="entry in ENTRIES" :key="entry" class="seg-btn" type="button"
            :aria-pressed="policy.entry === entry" @click="policy.entry = entry">{{ t.entries[entry] }}</button>
        </div>
        <strong>{{ t.rpm }}</strong>
        <div class="seg-group" role="group" :aria-label="t.rpm">
          <button v-for="rpm in SESSION_RATES" :key="rpm" class="seg-btn" type="button"
            :aria-pressed="policy.sessionRpm === rpm" @click="policy.sessionRpm = rpm">{{ rpm }}</button>
        </div>
        <button v-for="key in SWITCHES" :key="key" type="button" class="switch" role="switch"
          :aria-checked="policy[key]" @click="policy[key] = !policy[key]">
          {{ t.switches[key] }}<i aria-hidden="true" />
        </button>
        <p v-if="model.observing" class="warn">{{ t.observeAll }}</p>
        <details class="toml">
          <summary>{{ t.file }}<span>{{ t.policy }}</span></summary>
          <div class="sg-row">
            <CopyButton :locale="locale" :text="snippet" />
            <a :href="siteLinks(locale).docs + 'configuration'" class="link-btn">{{ t.docs }} ↗</a>
          </div>
          <code v-for="(line, i) in snippet.split('\n')" :key="i">
            <template v-if="line.includes(' = ')">{{ line.split(' = ')[0] }} = <b>{{ line.split(' = ')[1] }}</b></template>
            <strong v-else>{{ line }}</strong>
          </code>
        </details>
      </div>
      <div class="traffic card">
        <div class="sg-row legend">
          <span v-for="name in t.legend" :key="name">{{ name }}</span>
        </div>
        <article v-for="(lane, key) in model.lanes" :key="key" class="lane" :data-lane="key">
          <div class="sg-row">
            <SiteIcon :name="icons[key]" />
            <h3>{{ t.lanes[key] }}</h3>
            <span class="mono">{{ lane.total.toLocaleString("en-US") }} {{ t.unit }}</span>
            <b :class="['badge', lane.blocked ? 'badge-err' : lane.gated ? 'badge-warn' : 'badge-ok']">
              {{ outcomes[key][0] }}
            </b>
          </div>
          <TrafficBar :counts="[lane.allowed, lane.gated, lane.blocked]" />
          <div class="lane-note">
            <div class="sg-row">
              <b v-if="lane.allowed" class="ok">{{ percent(lane.allowed, lane.total) }}</b>
              <b v-if="lane.gated" class="warn">{{ percent(lane.gated, lane.total) }}</b>
              <b v-if="lane.blocked" class="err">{{ percent(lane.blocked, lane.total) }}</b>
            </div>
            <span v-if="key !== 'crawlers'">{{ model.observing && key === 'pool' ? t.observeAll : outcomes[key][1] }}</span>
            <div v-else class="sg-row">
              <span v-for="(name, index) in t.bots" :key="name">
                {{ name }} <b :class="botResults[index] === 403 ? 'err' : botResults[index] === t.click ? 'warn' : 'ok'">{{ botResults[index] }}</b>
              </span>
            </div>
          </div>
        </article>
      </div>
    </div>
    <p class="model-note">{{ t.modelNote }}</p>
  </section>
</template>

<style scoped>
.simulator { margin-block: 36px 60px; }
.gears, .scoreboard, .sim-body { display: grid; gap: 12px; grid-template-columns: repeat(4,minmax(0,1fr)); }
.gears button {
  display: grid;
  gap: 5px;
  text-align: left;
  padding: 16px 20px;
  border: 1px solid var(--border-strong);
  border-radius: 14px;
  background: var(--surface);
}
.gears button:hover { border-color: var(--ok-dot); }
.gears button[aria-pressed=true] { color: var(--ok); background: var(--ok-bg); border-color: var(--ok-dot); box-shadow: inset 0 0 0 1px var(--ok-dot); }
.gears strong { font-size: 16px; }
.gears span, .scoreboard span, .model-note, .toml span { color: var(--muted); font-size: 13px; }
.scoreboard { grid-template-columns: repeat(3,minmax(0,1fr)); margin: 16px 0; padding: 22px 0; background: linear-gradient(105deg,var(--ok-bg),var(--surface),var(--accent-bg)); border: 1px solid var(--border); border-radius: 16px; gap: 0; }
.scoreboard div { min-width: 0; }
.scoreboard > div { padding-inline: clamp(16px,2.5vw,36px); }
.scoreboard > div + div { border-left: 1px solid var(--border); }
.scoreboard b { font-size: clamp(26px,3vw,40px); letter-spacing: -.05em; }
.scoreboard h3 { font-weight: 600; }
.scoreboard i { background: var(--ok-dot); border-radius: inherit; }
.scoreboard .bar-track { margin-bottom: 10px; background: var(--border); }
.scoreboard > div:last-child i { background: var(--accent); }
.sim-body { grid-template-columns: minmax(310px, .46fr) minmax(0,1fr); align-items: start; gap: 16px; }
.tuning { padding-block: 22px; }
.tuning strong { display: block; color: var(--muted); font-size: 13px; font-weight: 550; }
.tuning .seg-group { display: flex; margin: 9px 0 20px; }
.seg-btn { padding: 7px 4px; font-size: 12px; }
.tuning .seg-btn[aria-pressed=true] { background: var(--ok); color: var(--surface); }
.switch { display: flex; justify-content: space-between; align-items: center; padding: 14px 0; border-top: 1px solid var(--border); width: 100%; font-size: 13px; font-weight: 550; }
.switch i { width: 36px; padding: 3px; border-radius: 20px; background: var(--border-strong); }
.switch i::before { display: block; content: ""; width: 16px; height: 16px; border-radius: 50%; background: var(--surface); transition: transform .2s; }
.switch[aria-checked=true] i { background: var(--ok-dot); }
.switch[aria-checked=true] i::before { transform: translateX(14px); }
.toml { margin-top: 14px; border-top: 1px solid var(--border); padding-top: 16px; }
.toml summary { font: 600 14px var(--mono); }
.toml span { display: block; margin-top: 6px; font: 12px var(--sans); }
.toml .sg-row { margin: 12px 0; }
.toml code { display: block; min-height: 1em; font: 12px/1.65 var(--mono); }
.toml strong { color: var(--accent); }
.toml b { color: var(--ok); }
.legend { padding-bottom: 14px; font-size: 12px; color: var(--muted); gap: 16px; }
.legend span::before { content: ""; display: inline-block; height: 8px; width: 8px; background: var(--ok-dot); border-radius: 50%; margin-right: 5px; }
.legend span:nth-child(2)::before { background: var(--warn-dot); }
.legend span:last-child::before { background: var(--err-dot); }
.lane { border-top: 1px solid var(--border); padding: 14px 0; }
.lane:last-child { padding-bottom: 0; }
.lane svg { color: var(--accent); }
.lane .mono { margin-left: auto; color: var(--muted); }
.lane .traffic-bar { margin: 9px 0; }
.lane-note { display: flex; flex-wrap: wrap; gap: 5px 12px; font-size: 12px; color: var(--muted); }
.model-note { margin-top: 14px; }
@media (max-width: 930px) {
  .sim-body { grid-template-columns: minmax(0,1fr); }
  .gears { grid-template-columns: repeat(2,minmax(0,1fr)); }
}
@media (max-width: 600px) {
  .gears { gap: 8px; }
  .gears button { padding: 12px; }
  .gears strong, .lane h3 { font-size: 14px; }
  .gears span, .scoreboard span { font-size: 11px; }
  .scoreboard { padding: 14px 0; }
  .scoreboard > div { padding-inline: 10px; }
  .scoreboard h3 { min-height: 3.1em; font-size: 12px; }
  .lane h3 { width: calc(100% - 30px); }
  .lane .mono { margin-left: 0; margin-right: auto; }
  .legend { gap: 8px; font-size: 11px; }
}
</style>
