<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { ARCHITECTURE_COPY } from "../data/architectureCopy";
import { siteLinks, type SiteLocale } from "../data/landingCopy";
import FeatureDiagram from "./FeatureDiagram.vue";
import MemoryLayout from "./MemoryLayout.vue";
import PassInspector from "./PassInspector.vue";
import ReplayInspector from "./ReplayInspector.vue";
import SiteIcon from "./SiteIcon.vue";

const props = defineProps<{ locale: SiteLocale }>();
const copy = computed(() => ARCHITECTURE_COPY[props.locale]);
const icons = ["shield", "layers", "ram", "pipeline"] as const;
const links = computed(() => siteLinks(props.locale));
const active = ref("engine");
const navigation = ref<HTMLElement>();

function trackChapter() {
  const bar = navigation.value;
  if (!bar) return;
  const chapters = copy.value.sections;
  const threshold = bar.getBoundingClientRect().bottom + 96;
  const atEnd = window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2;
  const current = atEnd ? chapters.at(-1) : chapters.findLast(({ id }) => {
    const section = document.getElementById(id);
    return section && section.getBoundingClientRect().top <= threshold;
  });
  active.value = current?.id ?? "engine";
  const link = bar.querySelector<HTMLAnchorElement>('a[href="#' + active.value + '"]');
  if (link && (link.offsetLeft < bar.scrollLeft || link.offsetLeft + link.offsetWidth > bar.scrollLeft + bar.clientWidth)) {
    bar.scrollLeft = link.offsetLeft - (bar.clientWidth - link.offsetWidth) / 2;
  }
}

onMounted(() => {
  trackChapter();
  window.addEventListener("scroll", trackChapter, { passive: true });
  window.addEventListener("resize", trackChapter);
});
onBeforeUnmount(() => {
  window.removeEventListener("scroll", trackChapter);
  window.removeEventListener("resize", trackChapter);
});
</script>

<template>
  <main class="sg-page sg-architecture">
    <header class="sg-container sg-arch-intro">
      <div class="sg-intro">
        <div class="sg-eyebrow">{{ copy.eyebrow }}</div>
        <h1>{{ copy.heading }}</h1>
        <p>{{ copy.intro }}</p>
      </div>
      <ol class="kernel-stack">
        <li v-for="([stage, detail], i) in copy.stack" :key="stage">
          <SiteIcon :name="icons[i]!" /><strong>{{ stage }}</strong><span>{{ detail }}</span>
        </li>
      </ol>
    </header>

    <div class="chapter-bar">
      <nav ref="navigation" class="sg-container" :aria-label="copy.chapters">
        <a v-for="section in copy.sections" :key="section.id" :href="'#' + section.id"
          :aria-current="active === section.id ? 'location' : undefined">
          {{ section.label }}
        </a>
      </nav>
    </div>

    <div class="sg-container">
      <section v-for="(section, index) in copy.sections" :id="section.id" :key="section.id"
        class="chapter split" :aria-labelledby="section.id + '-title'">
        <div class="chapter-copy">
          <div class="sg-eyebrow">{{ String(index + 1).padStart(2, "0") }} / {{ section.label }}</div>
          <h2 :id="section.id + '-title'">{{ section.title }}</h2>
          <p>{{ section.summary }}</p>
          <div class="contrast">
            <div v-for="([label, text], variant) in section.contrast" :key="variant" :class="variant">
              <strong>{{ label }}</strong>
              <span>{{ text }}</span>
            </div>
          </div>
          <ul class="spec-pills">
            <li v-for="pill in section.pills" :key="pill">{{ pill }}</li>
          </ul>
        </div>

        <MemoryLayout v-if="section.id === 'engine'" :copy="copy.memory" />
        <PassInspector v-else-if="section.id === 'pass-and-api'" :copy="copy.pass" />
        <ReplayInspector v-else-if="section.id === 'api-shield'" :copy="copy.replay" />

        <div v-else class="technical">
          <div v-if="section.id === 'wasm-vm'" class="route-row">
            <code>{{ copy.figures.probe }}</code> → <code>{{ copy.figures.check }}</code>
          </div>
          <table v-if="section.id === 'crawlers-gearbox'">
            <thead><tr><th v-for="title in copy.matrix" :key="title">{{ title }}</th></tr></thead>
            <tbody>
              <tr v-for="([name, source, action], row) in copy.crawlers" :key="name">
                <th scope="row">{{ name }}</th><td>{{ source }}</td>
                <td :class="row < 3 ? 'ok' : row === 3 ? 'warn' : 'err'">{{ action }}</td>
              </tr>
            </tbody>
          </table>
          <FeatureDiagram :id="section.id" :locale="locale" />
          <div v-if="section.id === 'wasm-vm'" class="route-row">
            <code>{{ copy.figures.report }}</code> → <code>{{ copy.figures.target }}</code>
          </div>
          <div v-else-if="section.id === 'kinematics'" class="route-row">
            <span class="warn">{{ copy.figures.uncertain }}</span> → <code>{{ copy.figures.confirm }}</code> → <span class="ok">{{ copy.figures.verified }}</span>
          </div>
        </div>
      </section>
      <div class="sg-row sg-actions">
        <a class="btn-primary" :href="links.playground">{{ copy.lab }} <SiteIcon name="arrow" /></a>
        <a class="btn" :href="links.docs + 'security-model'">{{ copy.docs }}</a>
      </div>
    </div>
  </main>
</template>

<style src="../architecture.css"></style>
