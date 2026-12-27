<script setup lang="ts">
const paths = {
  browser: "M3 3.5h18v14H3z M3 8h18M6 5.75h.2M9 5.75h.2 M9 21h6M12 18v3",
  scraper: "M5 7h14a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V9a2 2 0 0 1 2-2ZM9 12v3m6-3v3M12 7V3H9M1 12v3m22-3v3",
  cookie: "M21.4 13.2A9.5 9.5 0 1 1 10.8 2.6 5.5 5.5 0 0 0 16 8a5.5 5.5 0 0 0 5.4 5.2ZM7 11h.4m5 5h.4M8 16h.4M17 3h.3m3 4h.3",
  api: "m7 7-5 5 5 5m10-10 5 5-5 5M14 4l-4 16",
  origin: "M3 3.5h18v7H3zM3 13.5h18v7H3z M6.5 7H7m-.5 10H7M11 7h6m-6 10h6",
  denied: "m5 5 14 14M19 5 5 19",
  pipeline: "M2 12h5l3-9 4 18 3-9h5",
  box: "M12 2 2.8 7v10l9.2 5 9.2-5V7L12 2ZM3 7l9 5 9-5m-9 5v10M7.5 4.5l9 5",
  ram: "M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3",
  speed: "M20 18a10 10 0 1 0-16 0h16Zm-8-4 5-6M5 12h1m1-4h1m4-3v1m6 6h1",
  shield: "M12 2 3.7 5.4v6c0 4.7 3.7 8.1 8.3 10.6 4.6-2.5 8.3-5.9 8.3-10.6v-6L12 2ZM8 12l2.6 2.6L16 9.2",
  layers: "M3 5h18v3.2H3zM5.5 10.4h13v3.2h-13zM8 15.8h8V19H8z",
  arrow: "M4 12h16m-7-7 7 7-7 7",
  diagonal: "M5 19 19 5M6 5h13v13",
  check: "m4 12 5 5L20 6",
};
defineProps<{ name: keyof typeof paths }>();
</script>

<template>
  <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none"
    stroke="currentColor" stroke-linejoin="round" stroke-linecap="round" stroke-width="1.7">
    <path :d="paths[name]" />
  </svg>
</template>
