<script setup lang="ts" generic="Key extends string">
import { navigateTabs } from "../../../../web/admin/src/utils/tabs";

defineProps<{
  id: string;
  label: string;
  tabs: readonly { id: Key; label: string; count?: number }[];
}>();
const active = defineModel<Key>({ required: true });
</script>

<template>
  <div class="seg-group" role="tablist" :aria-label="label" @keydown="navigateTabs">
    <button
      v-for="tab in tabs"
      :key="tab.id"
      type="button"
      class="seg-btn"
      role="tab"
      :id="`${id}-${tab.id}`"
      :aria-selected="active === tab.id"
      :aria-controls="id"
      :tabindex="active === tab.id ? 0 : -1"
      @click="active = tab.id"
    >
      {{ tab.label }}
      <span v-if="tab.count != null" class="tab-count">{{ tab.count }}</span>
    </button>
  </div>
</template>
