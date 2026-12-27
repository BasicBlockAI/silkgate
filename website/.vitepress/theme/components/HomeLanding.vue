<script setup lang="ts">
import { computed } from "vue";
import { LANDING_COPY, siteLinks, type SiteLocale } from "../data/landingCopy";
import DashboardShowcase from "./DashboardShowcase.vue";
import RequestPipeline from "./RequestPipeline.vue";
import SiteIcon from "./SiteIcon.vue";
import ComparisonMatrix from "./ComparisonMatrix.vue";
import PassCapacity from "./PassCapacity.vue";

const props = defineProps<{ locale: SiteLocale }>();
const copy = computed(() => LANDING_COPY[props.locale]);
const links = computed(() => siteLinks(props.locale));
const metricIcons = ["speed", "shield", "box", "ram"] as const;
const revealMs = 200;
const timingMs = [15, 1000 / 60, revealMs];
const maxKiB = computed(() => Math.max(...copy.value.assets.map(asset => asset.kib)));
</script>

<template>
  <main class="sg-page sg-home">
    <div class="sg-container">
      <section class="sg-hero">
        <div class="sg-intro">
          <div class="sg-eyebrow">{{ copy.eyebrow }}</div>
          <h1>
            <span>{{ copy.heroHeading }}</span>
            <span>{{ copy.heroAccent }}</span>
          </h1>
          <p>{{ copy.heroSub }}</p>
          <div class="sg-row sg-actions">
            <a :href="links.playground" class="btn-primary">{{ copy.ctaPlayground }} <SiteIcon name="arrow" /></a>
            <a :href="links.architecture" class="btn"><SiteIcon name="layers" /> {{ copy.ctaArchitecture }}</a>
          </div>
          <a class="sg-live-link" href="#live-console"><span class="sg-dot" />{{ copy.ctaConsole }}</a>
        </div>
        <RequestPipeline :copy="copy" />
      </section>

      <dl id="benchmarks" class="sg-stat-strip">
        <div v-for="(stat, i) in copy.stats" :key="stat.num">
          <dt><SiteIcon :name="metricIcons[i]!" />{{ stat.label }}</dt>
          <dd>{{ stat.num }}</dd>
          <dd class="sg-stat-note">{{ stat.note }}</dd>
        </div>
      </dl>

      <section class="sg-band">
        <div class="sg-section-head">
          <h2>{{ copy.featuresHeading }}</h2>
          <a :href="links.architecture">{{ copy.ctaArchitecture }} <SiteIcon name="arrow" /></a>
        </div>
        <div class="sg-bento">
          <article class="wide">
            <h3>{{ copy.engine.title }}</h3>
            <p>{{ copy.engine.summary }}</p>
            <PassCapacity :copy="copy.engine" />
          </article>
          <article>
            <h3>{{ copy.timing.title }}</h3>
            <p>{{ copy.timing.summary }}</p>
            <dl class="sg-ruler">
              <div v-for="([label, duration], i) in copy.timing.rows" :key="label">
                <dt>{{ label }}</dt>
                <dd>{{ duration }}</dd>
                <dd aria-hidden="true" class="bar-track"><i :style="{ width: timingMs[i]! / revealMs * 100 + '%' }" /></dd>
              </div>
            </dl>
          </article>
          <article>
            <h3>{{ copy.network.title }}</h3>
            <p>{{ copy.network.summary }}</p>
            <div class="sg-split">
              <div class="sg-row">
                <SiteIcon name="origin" />{{ copy.network.office }}
                <SiteIcon name="arrow" /><strong>{{ copy.network.quotas }}</strong>
              </div>
              <div class="sg-quotas" aria-hidden="true"><i v-for="seat in 200" :key="seat" /></div>
              <div class="sg-row"><SiteIcon name="browser" />{{ copy.network.roam }}
                <span class="badge badge-ok">{{ copy.network.mobile }}</span>
              </div>
              <div class="sg-row"><SiteIcon name="api" />{{ copy.network.mismatch }}
                <span class="badge badge-err">{{ copy.network.blocked }}</span>
              </div>
            </div>
          </article>
          <article class="wide">
            <h3>{{ copy.kernel.title }}</h3>
            <p>{{ copy.kernel.summary }}</p>
            <dl class="sg-package">
              <div v-for="asset in copy.assets" :key="asset.icon">
                <dt><SiteIcon :name="asset.icon" />{{ asset.label }}</dt>
                <dd><i :style="{ width: asset.kib / maxKiB * 100 + '%' }" /></dd>
                <dd>{{ asset.size }}</dd>
              </div>
            </dl>
            <div class="sg-row">
              <span class="badge badge-ok"><SiteIcon name="pipeline" />{{ copy.kernel.streaming }}</span>
              <small>{{ copy.gzipNote }}</small>
            </div>
          </article>
        </div>
      </section>

      <ComparisonMatrix :copy="copy.comparison" />
      <DashboardShowcase :locale="locale" />
      <footer class="sg-footer">
        <span>{{ copy.copyright }}</span>
        <div class="sg-row">
          <a :href="links.docs">{{ copy.docsLabel }} →</a>
          <a href="#live-console">{{ copy.ctaConsole }} →</a>
        </div>
      </footer>
    </div>
  </main>
</template>
