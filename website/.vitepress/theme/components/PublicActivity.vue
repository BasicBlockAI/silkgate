<script setup lang="ts">
import { computed, ref } from "vue";
import {
  SAMPLE_SHOWCASE_BASE_UNIX,
  type PublicInterceptItem,
  type ShowcaseLocaleCopy,
} from "../data/showcaseCopy";
import type { SiteLocale } from "../data/landingCopy";
import { describeInterceptForensics } from "../data/forensics";
import {
  type InterceptFilterKind,
  countInterceptFilterGroups,
  filterInterceptRecords,
  resolveEffectiveInterceptAction,
  resolveInterceptBadgeTone,
} from "../../../../web/admin/src/utils/inspector-helpers";
import { formatInterceptNetworkTag } from "../../../../web/admin/src/utils/policy-helpers";

const props = defineProps<{
  items: readonly PublicInterceptItem[];
  t: ShowcaseLocaleCopy;
  locale: SiteLocale;
  searchable?: boolean;
  highlighted?: number;
  sample: boolean;
  nowUnix?: number;
}>();
const copy = computed(() => props.t.intercepts);
const filter = ref<InterceptFilterKind>("all");
const query = ref("");
const referenceUnix = computed(() =>
  props.sample ? SAMPLE_SHOWCASE_BASE_UNIX : props.nowUnix || Math.floor(Date.now() / 1000),
);
function effectiveAction(row: Pick<PublicInterceptItem, "action" | "timestamp_unix">): string {
  return resolveEffectiveInterceptAction(row.action, row.timestamp_unix, referenceUnix.value);
}
function badgeTone(row: Pick<PublicInterceptItem, "action" | "timestamp_unix">) {
  return resolveInterceptBadgeTone(effectiveAction(row));
}
const counts = computed(() => countInterceptFilterGroups(props.items));
const filters = computed(() => ({
  all: copy.value.filterAll,
  blocked: copy.value.filterBlocked,
  challenged: copy.value.filterChallenged,
  api_shield: copy.value.filterApiShield,
  observed: copy.value.filterObserved,
}));
const filtered = computed(() =>
  filterInterceptRecords(props.items, filter.value, query.value, (row) => {
    const resolved = effectiveAction(row);
    return [
      copy.value.categories[row.category],
      copy.value.reasons[row.reason],
      resolved,
      copy.value.actions[resolved],
    ].join(" ");
  }),
);
const clock = computed(
  () =>
    new Intl.DateTimeFormat("en-GB", {
      timeStyle: "medium",
      timeZone: props.sample ? "UTC" : undefined,
    }),
);
defineExpose({
  reset() {
    filter.value = "all";
    query.value = "";
  },
});
</script>

<template>
  <div v-if="searchable" class="card-head-row">
    <div class="seg-group" role="group" :aria-label="t.nav.liveIntercepts">
      <button
        v-for="(name, key) in filters"
        :key="key"
        type="button"
        class="seg-btn"
        :aria-pressed="filter === key"
        @click="filter = key"
      >
        {{ name }} <span class="tab-count">{{ counts[key] }}</span>
      </button>
    </div>
    <input
      v-model="query"
      type="search"
      :placeholder="copy.searchPlaceholder"
      :aria-label="copy.searchPlaceholder"
    />
  </div>
  <p v-if="!filtered.length" class="quiet" role="status">
    {{ items.length ? copy.noMatchEmpty : copy.empty }}
  </p>
  <div v-else class="activity-events">
    <div class="activity-head" aria-hidden="true">
      <span v-for="label in t.columns" :key="label">{{ label }}</span>
      <span></span>
    </div>
    <div class="activity-list">
      <div v-for="row in filtered" :key="row.uid" class="activity-row" :class="{ triggered: row.uid === highlighted }">
        <details class="activity">
          <summary>
            <time>
              {{ clock.format(row.timestamp_unix * 1000) }}
              <b v-if="row.uid === highlighted" class="trigger-label">{{ t.highlight }}</b>
            </time>
            <strong class="activity-path">
              <span class="method">{{ row.method }}</span><span class="path-text">{{ row.path }}</span>
            </strong>
            <span class="activity-source"
              >{{ row.client_ip }} · {{ formatInterceptNetworkTag(row) }}</span
            >
            <span class="activity-reason">{{ copy.reasons[row.reason] ?? row.reason }}</span>
            <span :class="['badge', 'badge-' + badgeTone(row)]">{{
              copy.actions[effectiveAction(row)] ?? "—"
            }}</span>
          </summary>
          <div class="activity-detail">
            <aside class="forensics">
              <strong>{{ t.forensics }}</strong>
              <p>{{ describeInterceptForensics(row, effectiveAction(row), locale) }}</p>
            </aside>
            <strong class="mono">{{ row.method }} {{ row.path }}</strong>
            <span
              >{{ row.client_ip }} · {{ formatInterceptNetworkTag(row) }}
              <span v-if="row.is_datacenter" class="badge badge-warn">{{
                t.topAsns.datacenterBadge
              }}</span>
            </span>
            <span
              >{{ copy.categories[row.category] ?? row.category }} ·
              {{ copy.reasons[row.reason] ?? row.reason }}</span
            >
            <span class="mono">{{ row.user_agent || copy.userAgentEmpty }}</span>
          </div>
        </details>
      </div>
    </div>
  </div>
</template>
