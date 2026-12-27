<script setup lang="ts">
import { computed, provide, watchPostEffect } from "vue";
import { dataSymbol, useData } from "vitepress";
import DefaultTheme from "vitepress/theme";
import { NAVIGATION_COPY } from "../data/landingCopy";

const data = useData();
const labels = computed(() => NAVIGATION_COPY[data.lang.value === "zh-CN" ? "zh-CN" : "en"]);

// Scope translated menu names to this render, including static page generation.
const site = computed(() => {
  const current = data.site.value;
  return {
    ...current,
    locales: {
      ...current.locales,
      root: { ...current.locales.root, label: labels.value.en },
      zh: { ...current.locales.zh, label: labels.value.zh },
    },
  };
});
provide(dataSymbol, { ...data, site });

// The default navigation exposes no theme options for these three accessible names.
if (typeof document !== "undefined") {
  watchPostEffect(() => {
    const copy = labels.value;
    const main = document.getElementById("main-nav-aria-label");
    if (main) main.textContent = copy.main;
    document.querySelector(".VPNavBarHamburger")?.setAttribute("aria-label", copy.mobile);
    document.querySelector(".VPNavBarExtra > button")?.setAttribute("aria-label", copy.extra);
  });
}
</script>

<template>
  <DefaultTheme.Layout />
</template>
