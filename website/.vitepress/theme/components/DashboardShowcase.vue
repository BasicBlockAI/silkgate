<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, shallowRef } from "vue";
import type { SiteLocale } from "../data/landingCopy";
import {
  SHOWCASE_COPY,
  buildSampleShowcasePayload,
  type PublicMetricsView,
  type PublicInterceptItem,
} from "../data/showcaseCopy";
import { matchShowcaseProbe, type ShowcaseProbe } from "../data/forensics";
import SegmentTabs from "./SegmentTabs.vue";
import ConsoleOverview from "./ConsoleOverview.vue";
import PublicActivity from "./PublicActivity.vue";

const props = defineProps<{ locale: SiteLocale }>();
const t = computed(() => SHOWCASE_COPY[props.locale]);
type ConsoleTab = "overview" | "inspector";
const activeTab = ref<ConsoleTab>("overview");
const inspector = ref<InstanceType<typeof PublicActivity>>();
const probe = shallowRef<ShowcaseProbe>();
const highlighted = ref<number>();
const sample = buildSampleShowcasePayload();

interface LiveSnapshot {
  live: boolean;
  updated_at_unix: number;
  metrics: PublicMetricsView;
  intercepts: PublicInterceptItem[];
}

const live = shallowRef<LiveSnapshot>();
const initialLoading = ref(true);
const datasetMode = ref<"live" | "sample">("live");
const showingLive = computed(() => datasetMode.value === "live" && !!live.value);
const awaitingInitialLive = computed(
  () => datasetMode.value === "live" && initialLoading.value && !live.value,
);
const emptyBucket = { allowed: 0, challenged: 0, denied: 0 };
const loadingSnapshot = {
  metrics: {
    recent_60s_passed: 0,
    recent_60s_intercepted: 0,
    human_passed_total: 0,
    exempt_passed_total: 0,
    silent_challenges_issued: 0,
    checkbox_challenges_issued: 0,
    silent_challenges_solved: 0,
    checkbox_challenges_solved: 0,
    challenges_escalated: 0,
    datacenter_escalations_total: 0,
    challenges_rejected: 0,
    cookie_exports_blocked: 0,
    replays_or_pools_blocked: 0,
    dynamic_sigs_blocked: 0,
    session_rate_limited_total: 0,
    upstream_errors_total: 0,
    verified_seo: emptyBucket,
    social_preview: emptyBucket,
    ai_search: emptyBucket,
    ai_coding: emptyBucket,
    ai_training: emptyBucket,
    spoofed_seo: emptyBucket,
    top_asns: [],
  } satisfies PublicMetricsView,
  intercepts: [] as PublicInterceptItem[],
};
const data = computed(() => {
  if (showingLive.value && live.value) return live.value;
  if (awaitingInitialLive.value) return loadingSnapshot;
  return sample;
});
const tabs = computed(
  () =>
    [
      { id: "overview", label: t.value.nav.overview },
      {
        id: "inspector",
        label: t.value.nav.liveIntercepts,
        count: awaitingInitialLive.value ? undefined : data.value.intercepts.length,
      },
    ] as const,
);

const isPaused = ref(false);
const refreshFailed = ref(false);
const isTriggeringProbe = ref(false);
const now = ref(0);
const updated = computed(() => {
  if (refreshFailed.value) return t.value.stale;
  const elapsed = now.value - (live.value?.updated_at_unix ?? 0);
  return elapsed <= 3 ? t.value.updatedNow : t.value.updatedSecsAgo.replace("{s}", String(elapsed));
});

let pollTimer: ReturnType<typeof setInterval>;
let clockTimer: ReturnType<typeof setInterval>;
let request: AbortController | undefined;
let disposed = false;

async function fetchLiveShowcaseOnce(): Promise<boolean> {
  if (disposed) return false;
  request?.abort();
  const controller = new AbortController();
  request = controller;
  try {
    const res = await fetch("/playground/api/live-showcase.json", {
      headers: { Accept: "application/json" },
      cache: "no-store",
      signal: controller.signal,
    });
    if (!res.ok || !res.headers.get("content-type")?.includes("application/json")) return false;
    const payload: LiveSnapshot = await res.json();
    if (
      !payload.live ||
      !payload.metrics ||
      !Array.isArray(payload.intercepts) ||
      controller.signal.aborted
    )
      return false;
    live.value = {
      ...payload,
      intercepts: payload.intercepts.map((row) => ({ ...row, client_ip: "*.*.*.*" })),
    };
    now.value = Math.floor(Date.now() / 1000);
    if (probe.value && highlighted.value === undefined) {
      highlighted.value = matchShowcaseProbe(live.value.intercepts, probe.value)?.uid;
    }
    refreshFailed.value = false;
    return true;
  } catch {
    return false;
  } finally {
    if (controller === request) request = undefined;
  }
}

async function refresh() {
  try {
    const ok = await fetchLiveShowcaseOnce();
    if (!isPaused.value && showingLive.value && !isTriggeringProbe.value) refreshFailed.value = !ok;
  } finally {
    initialLoading.value = false;
  }
}

function showLive() {
  datasetMode.value = "live";
  if (!live.value) initialLoading.value = true;
  if (!isPaused.value && !isTriggeringProbe.value) void refresh();
}

function togglePause() {
  isPaused.value = !isPaused.value;
  if (isPaused.value) request?.abort();
  else void refresh();
}

function createUnwrappedFetch(): typeof fetch {
  if (typeof document === "undefined") return fetch;
  const frame = document.createElement("iframe");
  frame.style.display = "none";
  document.body.appendChild(frame);
  const pristine = frame.contentWindow?.fetch ? frame.contentWindow.fetch.bind(window) : fetch;
  document.body.removeChild(frame);
  return pristine;
}

async function triggerLiveDogfoodIntercept(): Promise<void> {
  if (isTriggeringProbe.value) return;
  isTriggeringProbe.value = true;
  try {
    request?.abort();
    const rawFetch = createUnwrappedFetch();
    const started = Date.now();
    const path = `/playground/api/shield?showcase_probe=${started}`;
    highlighted.value = undefined;
    probe.value = { path, started, previous: new Set(live.value?.intercepts.map(row => row.uid)) };
    await rawFetch(path, {
      headers: {
        Accept: "application/json",
        "X-Silkgate-Sig": "invalid",
      },
    });
    await new Promise((resolve) => setTimeout(resolve, 2200));
    if (await fetchLiveShowcaseOnce()) {
      datasetMode.value = "live";
      activeTab.value = "inspector";
      inspector.value?.reset();
      await nextTick();
      document.querySelector<HTMLElement>("#workspace-inspector")?.focus({ preventScroll: true });
    } else {
      refreshFailed.value = true;
    }
  } catch {
    probe.value = undefined;
    refreshFailed.value = true;
  } finally {
    isTriggeringProbe.value = false;
  }
}

function canAutoPoll(): boolean {
  return (
    !document.hidden &&
    showingLive.value &&
    !isPaused.value &&
    !request &&
    !isTriggeringProbe.value
  );
}

function onVisibilityChange() {
  if (canAutoPoll()) void refresh();
}

onMounted(() => {
  void refresh();
  pollTimer = setInterval(() => {
    if (canAutoPoll()) void refresh();
  }, 3500);
  clockTimer = setInterval(() => {
    now.value = Math.floor(Date.now() / 1000);
    if (probe.value && now.value - probe.value.started / 1000 > 30) {
      probe.value = undefined;
      highlighted.value = undefined;
    }
  }, 1000);
  document.addEventListener("visibilitychange", onVisibilityChange);
});

onBeforeUnmount(() => {
  disposed = true;
  request?.abort();
  clearInterval(pollTimer);
  clearInterval(clockTimer);
  document.removeEventListener("visibilitychange", onVisibilityChange);
});

async function open(tab: ConsoleTab) {
  activeTab.value = tab;
  await nextTick();
  document.getElementById("workspace-" + tab)?.focus({ preventScroll: true });
  document.getElementById("live-console")?.scrollIntoView({ block: "start" });
}
</script>

<template>
  <section id="live-console" class="sg-console" :aria-label="t.appTitle">
    <div class="sg-console-head">
      <div class="sg-row">
        <span class="sg-dot" :class="{ breathing: showingLive && !isPaused && !refreshFailed }" />
        <h2>{{ t.appTitle }}</h2>
        <span :class="['badge', showingLive && !refreshFailed ? 'badge-ok' : 'badge-warn']">
          {{ awaitingInitialLive ? t.checking : showingLive ? updated : t.sampleBadge }}
        </span>
        <span class="sg-privacy badge">
          <svg aria-hidden="true" width="14" height="14" viewBox="0 0 24 24" fill="none"
            stroke="currentColor" stroke-width="1.8">
            <rect x="5" y="10" width="14" height="11" rx="3" />
            <path d="M8 10V7a4 4 0 0 1 8 0v3m-4 4v3" />
          </svg>
          {{ t.readOnlyNote }}
        </span>
      </div>
      <div class="sg-row">
        <div class="seg-group" role="group" :aria-label="t.traffic">
          <button class="seg-btn" type="button" :aria-pressed="showingLive" @click="showLive">
            <span class="sg-dot" />{{ t.modeLiveBtn }}
          </button>
          <button
            class="seg-btn"
            type="button"
            :aria-pressed="!showingLive"
            :disabled="isTriggeringProbe"
            @click="datasetMode = 'sample'"
          >
            {{ t.modeSampleBtn }}
          </button>
        </div>
        <button
          type="button"
          class="btn btn-sm"
          :disabled="!showingLive || isTriggeringProbe"
          @click="togglePause"
        >
          {{ isPaused ? t.resumeBtn : t.pauseBtn }}
        </button>
        <button
          type="button"
          class="btn-primary btn-sm"
          :disabled="!live || isTriggeringProbe"
          @click="triggerLiveDogfoodIntercept"
        >
          {{ isTriggeringProbe ? t.triggeringTestBtn : t.triggerTestBtn }}
        </button>
      </div>
    </div>
    <div class="nav-bar">
      <span v-if="!live && !initialLoading && datasetMode === 'live'" class="sg-notice" role="status">{{ t.unavailable }}</span>
      <span v-if="!showingLive && live && refreshFailed" class="sg-notice err" role="status">{{ t.stale }}</span>
      <span v-if="showingLive && probe && !isTriggeringProbe && highlighted === undefined" class="sg-notice" role="status">{{ t.noEvent }}</span>
      <SegmentTabs id="workspace" v-model="activeTab" :tabs="tabs" :label="t.appTitle" />
    </div>
    <div
      role="tabpanel"
      tabindex="0"
      id="workspace"
      :aria-busy="awaitingInitialLive"
      :aria-labelledby="'workspace-' + activeTab"
    >
      <ConsoleOverview
        v-if="activeTab === 'overview'"
        :metrics="data.metrics"
        :items="data.intercepts"
        :sample="!showingLive"
        :now-unix="now"
        :t="t"
        :locale="locale"
        @open="open"
      />
      <section class="card" v-show="activeTab === 'inspector'">
        <PublicActivity
          ref="inspector"
          :t="t"
          :items="data.intercepts"
          :sample="!showingLive"
          :now-unix="now"
          :locale="locale"
          :highlighted="showingLive ? highlighted : undefined"
          searchable
        />
      </section>
    </div>
  </section>
</template>

<style src="../radar.css"></style>
