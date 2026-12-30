<script setup lang="ts">
import { computed, ref } from "vue";
import { overviewCards, crawlerTraffic } from "../../../../web/admin/src/utils/overview";
import { formatInterceptNetworkTag } from "../../../../web/admin/src/utils/policy-helpers";
import { buildTrendSeries } from "../../../../web/admin/src/utils/trend-helpers";
import type { PublicMetricsView, PublicInterceptItem, ShowcaseLocaleCopy } from "../data/showcaseCopy";
import type { SiteLocale } from "../data/landingCopy";
import PublicActivity from "./PublicActivity.vue";
import SegmentTabs from "./SegmentTabs.vue";
import TrafficBar from "./TrafficBar.vue";

const props = defineProps<{
  metrics: PublicMetricsView;
  items: readonly PublicInterceptItem[];
  t: ShowcaseLocaleCopy;
  locale: SiteLocale;
  sample: boolean;
  nowUnix?: number;
}>();
defineEmits<{ open: [target: "inspector"] }>();
const intel = ref<"events" | "networks">("events");
const pass = "var(--ok-dot)";
const check = "var(--warn-dot)";
const block = "var(--err-dot)";
const colors = [pass, check, block];
const palettes = {
  traffic: [pass, check],
  human: [pass, pass, pass, check],
  defense: [block, "var(--accent)", "#a77de8", check],
};
const cards = computed(() => overviewCards(props.metrics, props.t.overview).map(card => {
  // Exclude repeat requests from the split of exempt, silent and one-click visits.
  const counts = card.kind === "human"
    ? [props.metrics.exempt_passed_total + props.metrics.silent_challenges_solved, props.metrics.checkbox_challenges_solved]
    : card.fields.map(([, value]) => value);
  const palette = palettes[card.kind];
  return { ...card, counts, palette, barColors: card.kind === "human" ? palettes.traffic : palette };
}));
const crawlers = computed(() => crawlerTraffic(props.metrics, props.t.botCategories));
const trendSummary = computed(() => buildTrendSeries(props.metrics.trends, "24h", "", props.nowUnix));
const trendMax = computed(() => Math.max(4, trendSummary.value.maxBarTotal));
const keys = ["allowed", "challenged", "denied"] as const;
</script>

<template>
  <div class="hero-funnel-grid">
    <section v-for="card in cards" :key="card.kind" :class="['hero-card', card.kind]">
      <div class="hero-card-head">
        <h3>{{ card.label }}</h3>
        <span :class="['badge', 'badge-' + card.tone]">{{ card.badge }}</span>
      </div>
      <strong class="hero-big-num">{{ card.value.toLocaleString("en-US") }}</strong>
      <TrafficBar :counts="card.counts" :colors="card.barColors" />
      <dl class="metric-breakdown">
        <div v-for="([label, value], index) in card.fields" :key="label">
          <dt><i :style="{ background: card.palette[index] }" />{{ label }}</dt>
          <dd>{{ value.toLocaleString("en-US") }}</dd>
        </div>
      </dl>
    </section>
  </div>
  <section v-if="trendSummary.totalRequests > 0" class="card sg-trends-preview">
    <div class="card-head-row">
      <div class="sg-row">
        <h3>{{ t.trendsTitle }}</h3>
        <span class="badge">{{ t.trendsPersisted }}</span>
      </div>
      <div class="sg-row">
        <span v-for="(name, index) in t.labels" :key="name">
          <i :style="{ background: colors[index] }" />{{ name }}
        </span>
      </div>
    </div>
    <svg class="sg-trends-svg" viewBox="0 0 960 96" role="img" :aria-label="t.trendsTitle">
      <g v-for="(bar, idx) in trendSummary.bars" :key="bar.fromUnix">
        <rect
          v-if="bar.passed > 0"
          :x="idx * 10 + 2"
          :y="90 - (bar.passed / trendMax) * 82"
          width="6.5"
          :height="Math.max(1.5, (bar.passed / trendMax) * 82)"
          rx="1.2"
          :fill="pass"
        />
        <rect
          v-if="bar.challenged > 0"
          :x="idx * 10 + 2"
          :y="90 - ((bar.passed + bar.challenged) / trendMax) * 82"
          width="6.5"
          :height="Math.max(1.5, (bar.challenged / trendMax) * 82)"
          rx="1.2"
          :fill="check"
        />
        <rect
          v-if="bar.blocked > 0"
          :x="idx * 10 + 2"
          :y="90 - (bar.total / trendMax) * 82"
          width="6.5"
          :height="Math.max(1.5, (bar.blocked / trendMax) * 82)"
          rx="1.2"
          :fill="block"
        />
      </g>
    </svg>
  </section>
  <div class="sg-intel">
    <section class="card sg-crawlers">
      <div class="card-head-row">
        <h3>{{ t.botCategories.sectionTitle }}</h3>
        <div class="sg-row">
          <span v-for="(name, index) in t.labels" :key="name">
            <i :style="{ background: colors[index] }" />{{ name }}
          </span>
        </div>
      </div>
      <div class="sg-crawler" v-for="row in crawlers" :key="row.key">
        <strong>{{ row.label }}</strong>
        <TrafficBar :counts="keys.map(key => row.counts[key])" />
        <b>{{ row.total.toLocaleString("en-US") }}</b>
        <span class="visually-hidden" v-for="(key, index) in keys" :key="key">{{ t.labels[index] }} {{ row.counts[key] }}</span>
      </div>
    </section>
    <section class="card">
      <div class="card-head-row">
        <SegmentTabs id="intel" :label="t.nav.overview" v-model="intel" :tabs="[
          { id: 'events', label: t.latestInterceptsTab },
          { id: 'networks', label: t.topAsnsTab },
        ]" />
        <button class="link-btn" type="button" @click="$emit('open', 'inspector')">{{ t.viewAllLink }}</button>
      </div>
      <div role="tabpanel" id="intel" :aria-labelledby="'intel-' + intel" tabindex="0">
        <PublicActivity v-if="intel === 'events'" :items="items.slice(0, 5)" :t="t" :locale="locale"
          :sample="sample" :now-unix="nowUnix" />
        <div v-else-if="metrics.top_asns.length" class="sg-asns">
          <div v-for="row in metrics.top_asns.slice(0, 5)" :key="row.asn">
            <div class="sg-row">
              <strong>{{ formatInterceptNetworkTag(row) }}</strong>
              <span v-if="row.is_datacenter" class="badge badge-warn">{{ t.topAsns.datacenterBadge }}</span>
            </div>
            <TrafficBar :counts="keys.map(key => row[key])" />
            <div class="sg-row">
              <span v-for="(key, index) in keys" :key="key">
                <i :style="{ background: colors[index] }" />{{ t.labels[index] }} {{ row[key].toLocaleString("en-US") }}
              </span>
            </div>
          </div>
        </div>
        <p v-else class="quiet">{{ t.topAsns.empty }}</p>
      </div>
    </section>
  </div>
</template>

<style scoped>
.sg-trends-preview { margin-bottom: 14px; }
.sg-trends-svg { width: 100%; height: auto; max-height: 108px; display: block; margin-top: 8px; }
</style>
