<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import { formatInterceptNetworkTag } from "../../../../web/admin/src/utils/policy-helpers";
import { useData } from "vitepress";
import { siteLinks, type SiteLocale } from "../data/landingCopy";
import { PLAYGROUND_COPY } from "../data/playgroundCopy";
import SiteIcon from "./SiteIcon.vue";
import PostureSimulator from "./PostureSimulator.vue";
import LabResult from "./LabResult.vue";
import { useResult, response, type LabResponse } from "../data/labResult";

const props = defineProps<{ locale: SiteLocale }>();
const { isDark } = useData();
const copy = computed(() => PLAYGROUND_COPY[props.locale]);
const connecting = ref(true);
const liveGateway = ref(false);
const rawTrafficClass = ref("");
const network = ref("");
const resetting = ref(false);
const resetFailed = ref(false);
const checkboxNonce = ref(0);
const previewChecked = ref(false);

const visitorClassLabel = computed(() => {
  if (rawTrafficClass.value === "human") return copy.value.human;
  if (rawTrafficClass.value === "exempt") return copy.value.exempt;
  return copy.value.unknown;
});

const checkboxChallengeUrl = computed(() => {
  const langTag = props.locale === "zh-CN" ? "zh-CN" : "en";
  const themeTag = isDark.value ? "dark" : "light";
  const returnTo = encodeURIComponent(
    `/playground/gate/checkbox?lang=${langTag}&theme=${themeTag}`,
  );
  return `/__silkgate/challenge?lang=${langTag}&return_to=${returnTo}&v=${checkboxNonce.value}`;
});

onMounted(async () => {
  try {
    const res = await fetch("/playground/api/whoami", {
      headers: { Accept: "application/json" },
    });
    const contentType = res.headers.get("content-type") || "";
    if (res.ok && contentType.includes("application/json")) {
      const data = (await res.json()) as {
        behind_silkgate?: boolean;
        traffic_class?: string;
        country?: string;
        asn?: string;
      };
      if (data.behind_silkgate) {
        liveGateway.value = true;
        rawTrafficClass.value = data.traffic_class || "";
        if (data.country || data.asn) {
          network.value = formatInterceptNetworkTag({ country: data.country, asn: Number(data.asn) || null });
        }
      }
    }
  } catch {
    liveGateway.value = false;
  } finally {
    connecting.value = false;
  }
});

async function resetPassCookie() {
  resetting.value = true;
  resetFailed.value = false;
  try {
    const res = await fetch("/playground/api/reset-cookie", { method: "POST" });
    if (res.ok) return window.location.reload();
    resetFailed.value = true;
  } catch {
    resetFailed.value = true;
  } finally {
    resetting.value = false;
  }
}

const {
  result: silent,
  pending: checkingSilent,
  failed: silentFailed,
  run: runSilent,
} = useResult();
const { result: shield, pending: checkingApi, failed: apiFailed, run: runApi } = useResult();

async function silentProbe(): Promise<LabResponse> {
  if (!liveGateway.value)
    return { status: 200, elapsed: "10.2" };
  const started = performance.now();
  const res = await fetch("/playground/gate/silent", { headers: { Accept: "application/json" } });
  return response(res, started);
}

function createUnwrappedFetch(): typeof fetch {
  if (typeof document === "undefined") return fetch;
  const frame = document.createElement("iframe");
  frame.style.display = "none";
  document.body.appendChild(frame);
  const pristineFetch = frame.contentWindow?.fetch ? frame.contentWindow.fetch.bind(window) : fetch;
  document.body.removeChild(frame);
  return pristineFetch;
}

async function signed(): Promise<LabResponse> {
  if (!liveGateway.value)
    return { status: 200, elapsed: "1.4" };
  const started = performance.now();
  const res = await fetch(`/playground/api/shield?op=signed&t=${Date.now()}`, {
    headers: { Accept: "application/json" },
  });
  return response(res, started);
}

async function invalid(): Promise<LabResponse> {
  if (!liveGateway.value)
    return { status: 403, elapsed: "1.2" };
  const started = performance.now();
  const rawFetch = createUnwrappedFetch();
  const res = await rawFetch(`/playground/api/shield?op=forged&t=${Date.now()}`, {
    headers: {
      Accept: "application/json",
      "X-Silkgate-Sig": "invalid",
    },
  });
  return response(res, started);
}

async function burst(): Promise<LabResponse> {
  if (!liveGateway.value) {
    return {
      status: 429,
      elapsed: "14.8",
      burst: Array.from({ length: 10 }, (_, i) =>
        i < 8 ? { status: 200, retry: null } : { status: 429, retry: "42" },
      ),
    };
  }
  const started = performance.now();
  const statuses: NonNullable<LabResponse["burst"]> = [];
  for (let i = 1; i <= 10; i += 1) {
    const res = await fetch(`/playground/api/shield?burst=${i}&t=${Date.now()}`, {
      headers: { Accept: "application/json" },
    });
    const retry = res.headers.get("retry-after");
    statuses.push({ status: res.status, retry });
  }
  return {
    status: statuses.at(-1)!.status,
    elapsed: (performance.now() - started).toFixed(1),
    burst: statuses,
  };
}
</script>

<template>
  <main class="sg-page sg-labs">
    <div class="sg-container">
      <header class="sg-lab-intro">
        <div class="sg-eyebrow">{{ copy.eyebrow }}</div>
        <h1>{{ copy.title }}</h1>
        <p>{{ copy.desc }}</p>
      </header>
      <PostureSimulator :locale="locale" />
      <h2 id="live-lab">{{ copy.gateway }}</h2>
      <div class="sg-connection" role="status">
        <div class="sg-row">
          <span :class="['badge', liveGateway ? 'badge-ok' : 'badge-warn']">
            <span class="sg-dot" />
            {{ connecting ? copy.checking : liveGateway ? copy.live : copy.preview }}
          </span>
          <template v-if="liveGateway">
            <strong>{{ visitorClassLabel }}</strong>
            <span>{{ network || copy.direct }}</span>
          </template>
          <span v-if="resetFailed" class="err">{{ copy.error }}</span>
        </div>
        <button
          v-if="liveGateway"
          class="btn btn-sm"
          type="button"
          :disabled="resetting"
          @click="resetPassCookie"
        >
          {{ resetting ? copy.resetting : copy.reset }} ↻
        </button>
      </div>

      <div class="sg-lab-grid">
        <article class="card">
          <div class="sg-lab-title">
            <h3>{{ copy.first }}</h3>
            <span class="badge badge-ok">{{ copy.goal }}</span>
          </div>
          <p>{{ copy.timing }}</p>
          <div class="sg-row">
            <button type="button" class="btn-primary" :disabled="checkingSilent || connecting"
              @click="runSilent(silentProbe)">{{ copy.run }} <SiteIcon name="arrow" /></button>
          </div>
          <LabResult :copy="copy" :sample="!liveGateway" timing :result="silent"
            :pending="checkingSilent || connecting" :failed="silentFailed" />
        </article>

        <article class="card">
          <div class="sg-lab-title">
            <h3>{{ copy.second }}</h3>
            <span class="badge badge-accent">{{ copy.isolation }}</span>
          </div>
          <p>{{ copy.gesture }}</p>
          <div v-if="liveGateway" class="sg-row">
            <button class="btn" type="button" @click="checkboxNonce++">{{ copy.restart }} ↻</button>
            <a class="btn" :href="checkboxChallengeUrl" target="_blank" rel="noopener">{{ copy.full }}</a>
          </div>
          <iframe v-if="liveGateway" :key="checkboxChallengeUrl" :title="copy.second" :src="checkboxChallengeUrl"
            :style="{ colorScheme: isDark ? 'dark' : 'light' }" />
          <div v-else class="quiet">
            <label class="sg-preview-check">
              <input type="checkbox" v-model="previewChecked" :disabled="connecting" />
              {{ copy.sample }} · {{ copy.entries.checkbox }}
            </label>
            {{ connecting ? copy.checking : copy.offline }}
          </div>
        </article>

        <article class="card sg-shield">
          <div class="sg-lab-title">
            <h3>{{ copy.third }}</h3>
            <span class="badge badge-accent">{{ copy.signature }}</span>
          </div>
          <p>{{ copy.quota }}</p>
          <div class="sg-row">
            <button class="btn-primary" type="button" :disabled="checkingApi || connecting" @click="runApi(signed)">
              {{ copy.signed }}
            </button>
            <button class="btn" type="button" :disabled="checkingApi || connecting" @click="runApi(invalid)">
              {{ copy.invalid }}
            </button>
            <button class="btn" type="button" :disabled="checkingApi || connecting" @click="runApi(burst)">
              {{ copy.burst }}
            </button>
          </div>
          <LabResult :copy="copy" :sample="!liveGateway" :result="shield"
            :pending="checkingApi || connecting" :failed="apiFailed" />
        </article>
      </div>
      <footer class="sg-lab-foot">
        <span>{{ copy.footer }}</span>
        <a class="link-btn" :href="siteLinks(locale).console">{{ copy.home }}</a>
      </footer>
    </div>
  </main>
</template>
