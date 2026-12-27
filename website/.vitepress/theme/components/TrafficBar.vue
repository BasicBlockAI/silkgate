<script setup lang="ts">
import { computed } from "vue";

const props = defineProps<{ counts: number[]; colors?: readonly string[] }>();
const total = computed(() => props.counts.reduce((sum, n) => sum + n, 0));
const defaults = ["var(--ok-dot)", "var(--warn-dot)", "var(--err-dot)"];
</script>

<template>
  <div class="bar-track traffic-bar" aria-hidden="true">
    <i v-for="(count, index) in counts" :key="index"
      :style="{
        background: (colors ?? defaults)[index],
        width: (total ? count / total * 100 : 0) + '%',
        minWidth: count ? '2px' : 0,
      }" />
  </div>
</template>

<style scoped>
.traffic-bar { height: 9px; }
</style>
