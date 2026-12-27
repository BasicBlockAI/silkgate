<script setup lang="ts">
import { ref } from "vue";
import type { ArchitectureCopy } from "../data/architectureCopy";

defineProps<{ copy: ArchitectureCopy["memory"] }>();
const initialRevision = 1;
const revision = ref(initialRevision);
</script>

<template>
  <div class="technical memory">
    <div class="card-head-row">
      <h3>{{ copy.title }}</h3>
      <button class="btn btn-sm" type="button" @click="revision++">{{ copy.swap }} ↻</button>
    </div>
    <div class="snapshots" aria-live="polite">
      <div>{{ copy.existing }}<b>{{ copy.version }}{{ initialRevision }}</b></div>
      <div>{{ copy.current }}<b :key="revision" class="ok">{{ copy.version }}{{ revision }}</b></div>
    </div>
    <div class="streams">
      <div v-for="stream in copy.streams" :key="stream">
        {{ stream }}<i aria-hidden="true" />
      </div>
      <small>{{ copy.buffer }}</small>
    </div>
    <div v-for="(label, index) in copy.size" :key="label" class="usage">
      {{ label }}
      <div class="bar-track"><i v-if="index" /></div>
    </div>
    <span class="badge badge-accent">{{ copy.lookup }}</span>
  </div>
</template>

<style scoped>
.memory { font: 13px/1.6 var(--mono); }
.memory .card-head-row { font-family: var(--sans); }
.snapshots { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
.snapshots div { display: grid; gap: 8px; padding: 12px; background: var(--bg); border: 1px solid var(--border); border-radius: 10px; }
.snapshots b { color: var(--accent); font-size: 16px; }
.snapshots .ok { color: var(--ok); animation: switch-in .4s ease-out; }
.streams { margin-block: 16px; padding-bottom: 16px; border-bottom: 1px solid var(--border); }
.streams div { display: flex; gap: 16px; align-items: center; margin-top: 6px; }
.streams i { flex: 1; background: repeating-linear-gradient(90deg,var(--ok-dot) 0 10px, transparent 10px 24px); height: 6px; animation: stream 1s linear infinite; }
.streams div + div i { background-image: repeating-linear-gradient(90deg,var(--accent) 0 14px, transparent 14px 24px); animation-direction: reverse; }
.streams small { color: var(--muted); }
.usage .bar-track { margin: 5px 0 14px; height: 12px; }
.usage .bar-track::before { content: ""; width: 23.333%; background: var(--ok-dot); }
.usage i { flex: 1; background: var(--accent); }
@keyframes stream { to { background-position: 24px; } }
@keyframes switch-in { from { transform: translateY(4px); opacity: .45; } }
</style>
