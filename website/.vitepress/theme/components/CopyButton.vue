<script setup lang="ts">
import { ref, onUnmounted, watch } from "vue";
import { SHOWCASE_COPY } from "../data/showcaseCopy";
import type { SiteLocale } from "../data/landingCopy";

const props = defineProps<{ text: string; locale: SiteLocale }>();
const state = ref<"copiedBtn" | "copyFailed" | null>(null);
let timeout: ReturnType<typeof setTimeout>;
watch(
  () => props.text,
  () => {
    state.value = null;
  },
);
onUnmounted(() => clearTimeout(timeout));

async function copy() {
  clearTimeout(timeout);
  try {
    await navigator.clipboard.writeText(props.text);
    state.value = "copiedBtn";
  } catch {
    state.value = "copyFailed";
  }
  timeout = setTimeout(() => {
    state.value = null;
  }, 2000);
}
</script>

<template>
  <button type="button" class="btn btn-sm" aria-live="polite" @click="copy">
    {{ state ? SHOWCASE_COPY[locale][state] : SHOWCASE_COPY[locale].copyBtn }}
  </button>
</template>
