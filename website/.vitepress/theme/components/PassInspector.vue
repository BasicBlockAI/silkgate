<script setup lang="ts">
import { ref } from "vue";
import type { ArchitectureCopy } from "../data/architectureCopy";

defineProps<{ copy: ArchitectureCopy["pass"] }>();
const selected = ref(0);
const client = ref(0);
const marksPerLayer = 11;
</script>

<template>
  <div class="technical pass-map">
    <h3>{{ copy.title }}</h3>
    <div class="seal-map" aria-hidden="true">
      <div v-for="(layer, index) in copy.layers" :key="layer.name" :class="{ chosen: selected === index }">
        <i v-for="mark in marksPerLayer" :key="mark" />
      </div>
    </div>
    <div class="fields">
      <button v-for="(layer, index) in copy.layers" :key="layer.name" type="button"
        :aria-pressed="selected === index" @click="selected = index">
        <code>{{ copy.layer }} {{ index + 1 }}</code>{{ layer.name }}
      </button>
    </div>
    <p aria-live="polite">{{ copy.layers[selected]!.detail }}</p>
    <code>{{ copy.binding }}</code>
    <div class="seg-group">
      <button v-for="(name, index) in copy.clients" :key="name" type="button" class="seg-btn"
        :aria-pressed="client === index" @click="client = index">{{ name }}</button>
    </div>
    <output class="inspector-output" :class="{ err: client }">{{ copy.results[client] }}</output>
  </div>
</template>

<style scoped>
.seal-map { display: grid; grid-template-columns: repeat(4,1fr); margin-block: 20px; }
.seal-map div { display: flex; opacity: .42; }
.seal-map i { flex: 1; margin-right: 2px; background: var(--ink); height: 40px; border-radius: 3px; }
.seal-map .chosen { opacity: 1; filter: drop-shadow(0 0 6px color-mix(in srgb,var(--ink) 60%,transparent)); }
:is(.seal-map,.fields) > :first-child { --ink: var(--ok-dot); }
:is(.seal-map,.fields) > :nth-child(2) { --ink: var(--accent); }
:is(.seal-map,.fields) > :nth-child(3) { --ink: var(--warn-dot); }
:is(.seal-map,.fields) > :last-child { --ink: #aa83ed; }
.fields { display: grid; grid-template-columns: repeat(2,1fr); gap: 8px; }
.fields button { text-align: start; padding: 9px 10px; border: 1px solid var(--border); border-left: 3px solid var(--ink); border-radius: 8px; font-weight: 550; font-size: 13px; }
.fields button:hover, .fields button[aria-pressed=true] { border-color: var(--ink); background: color-mix(in srgb,var(--ink) 10%,transparent); }
.pass-map code { display: block; font: 12px/1.7 var(--mono); color: var(--muted); }
.pass-map p { margin: 14px 0; min-height: 3.3em; font-size: 14px; }
.seg-group { display: flex; margin-top: 8px; }
</style>
