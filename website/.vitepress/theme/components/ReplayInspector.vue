<script setup lang="ts">
import { computed, ref } from "vue";
import type { ArchitectureCopy } from "../data/architectureCopy";

defineProps<{ copy: ArchitectureCopy["replay"] }>();
const windowSize = 2048;
const visible = 64;
const leading = ref(49);
const initialPackets = () => new Set(Array.from({ length: 45 }, (_, index) => index + 1).concat(47, 49));
const received = ref(initialPackets());
const last = ref<number>();
const verdict = ref<"hint" | "accepted" | "duplicate" | "mismatch" | "stale">("hint");
const offset = computed(() => Math.floor((leading.value - 1) / visible) * visible);

function receive(sequence: number) {
  last.value = sequence;
  if (sequence <= leading.value - windowSize) verdict.value = "stale";
  else if (received.value.has(sequence)) verdict.value = "duplicate";
  else {
    verdict.value = "accepted";
    leading.value = Math.max(sequence, leading.value);
    received.value.add(sequence);
    if (sequence > windowSize) {
      for (const bit of received.value) {
        if (bit <= leading.value - windowSize) received.value.delete(bit);
      }
    }
  }
}
function changeQuery() {
  verdict.value = "mismatch";
  last.value = undefined;
}

function reset() {
  leading.value = 49;
  last.value = undefined;
  received.value = initialPackets();
  verdict.value = "hint";
}
</script>

<template>
  <div class="technical replay">
    <div class="route-row" role="group" :aria-label="copy.signing">
      <code v-for="step in copy.path" :key="step">{{ step }}</code>
    </div>
    <h3>{{ copy.heading }}</h3>
    <div class="bits" aria-hidden="true">
      <i v-for="bit in visible" :key="bit" :class="{ pending: !received.has(offset + bit), current: last === offset + bit }" />
    </div>
    <div class="bit-key">
      <span><i />{{ copy.arrived }}</span>
      <span><i class="pending" />{{ copy.pending }}</span>
      <code>#{{ offset + 1 }}–{{ offset + visible }}</code>
    </div>
    <div class="sg-row">
      <button v-for="sequence in [48,46,47,50]" :key="sequence" type="button" class="btn"
        @click="receive(sequence)">#{{ sequence }}</button>
      <button type="button" class="btn" @click="changeQuery">{{ copy.altered }}</button>
    </div>
    <div class="sg-row">
      <button type="button" class="link-btn" @click="receive(leading + windowSize)">{{ copy.advance }} →</button>
      <button type="button" class="link-btn" @click="reset">{{ copy.reset }} ↻</button>
    </div>
    <output class="inspector-output" :class="{ ready: verdict === 'hint', err: !['hint','accepted'].includes(verdict) }">
      <template v-if="last">#{{ last }} · </template>{{ copy[verdict] }}
    </output>
  </div>
</template>

<style scoped>
.replay .current { outline: 2px solid var(--fg); outline-offset: 1px; }
.replay .sg-row { margin-top: 16px; gap: 6px; }
.replay .btn { flex: 1 0 auto; padding: 7px 9px; }
.replay .link-btn:last-child { margin-left: auto; }
.bit-key { flex-wrap: wrap; gap: 14px; }
.bit-key code { margin-left: auto; }
</style>
