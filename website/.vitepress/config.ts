import { defineConfig } from "vitepress";

const LOCALE_PERSIST_HEAD_SCRIPT = `(() => {
  try {
    const key = "silkgate_site_locale";
    const path = location.pathname;
    if (path === "/zh" || path.startsWith("/zh/")) {
      localStorage.setItem(key, "zh-CN");
      return;
    }
    const translated =
      ["/", "/architecture", "/playground"].includes(path) ||
      path === "/docs" ||
      path.startsWith("/docs/");
    if (translated && localStorage.getItem(key) === "zh-CN") {
      const target = path === "/" ? "/zh/" : "/zh" + path;
      location.replace(target + location.search + location.hash);
    }
  } catch {
    // The URL still selects a language when storage is unavailable.
  }
})();`;

export default defineConfig({
  title: "SilkGate",
  description:
    "Self-hosted bot protection for websites and APIs. Stop vulnerability scanners and scrapers before their requests reach your origin, and rate-limit real browsers by session.",
  appearance: "dark",
  cleanUrls: true,
  markdown: {
    theme: {
      light: "min-light",
      dark: "min-dark",
    },
  },
  lastUpdated: false,
  head: [
    ["link", { rel: "icon", type: "image/svg+xml", href: "/logo.svg" }],
    ["meta", { name: "theme-color", media: "(prefers-color-scheme: light)", content: "#f5f8fa" }],
    ["meta", { name: "theme-color", media: "(prefers-color-scheme: dark)", content: "#080b12" }],
    ["script", {}, LOCALE_PERSIST_HEAD_SCRIPT],
    ["script", { src: "/__silkgate/sdk.js" }],
  ],
  themeConfig: {
    logo: "/logo.svg",
    siteTitle: "SilkGate",
    i18nRouting: true,
    socialLinks: [
      { icon: "github", link: "https://github.com/BasicBlockAI/silkgate" },
    ],
  },
  locales: {
    root: {
      label: "English",
      lang: "en-US",
      themeConfig: {
        logoLink: "/",
        nav: [
          { text: "Product", link: "/" },
          { text: "Architecture", link: "/architecture" },
          { text: "Live Lab", link: "/playground" },
          { text: "Docs", link: "/docs/", activeMatch: "^/docs/" },
        ],
        sidebar: {
          "/docs/": [
            {
              text: "Getting Started & Console",
              items: [
                { text: "5-Minute Quickstart & Setup", link: "/docs/" },
                { text: "Where SilkGate Fits on Your Server", link: "/docs/modes" },
                { text: "Your First Day in the Web Console", link: "/docs/onboarding" },
              ],
            },
            {
              text: "Policy & Protection Guides",
              items: [
                { text: "Route Recipes and Settings", link: "/docs/configuration" },
                { text: "Limit and Sign Browser API Calls", link: "/docs/api-shield" },
                { text: "Search Crawlers, GeoIP and Busy Servers", link: "/docs/bots-and-geoip" },
              ],
            },
            {
              text: "Architecture & Troubleshooting",
              items: [
                { text: "Troubleshooting Common Problems", link: "/docs/faq" },
                { text: "How Browser Checks Work", link: "/docs/security-model" },
              ],
            },
          ],
        },
        outline: { label: "On this page", level: [2, 3] },
        docFooter: { prev: "Previous", next: "Next" },
      },
    },
    zh: {
      label: "简体中文",
      lang: "zh-CN",
      link: "/zh/",
      description:
        "适用于网站和 API 的自托管防爬网关。把漏洞扫描器和采集脚本拦在源站外，对真实浏览器按会话限流，单个可执行文件内置 Web 控制台。",
      themeConfig: {
        logoLink: "/zh/",
        nav: [
          { text: "产品概览", link: "/zh/" },
          { text: "技术架构", link: "/zh/architecture" },
          { text: "在线实测", link: "/zh/playground" },
          { text: "产品文档", link: "/zh/docs/", activeMatch: "^/zh/docs/" },
        ],
        sidebar: {
          "/zh/docs/": [
            {
              text: "快速接入与控制台",
              items: [
                { text: "5 分钟快速安装与部署", link: "/zh/docs/" },
                { text: "我的网站适合哪种接入方式？", link: "/zh/docs/modes" },
                { text: "第一天用控制台，四步开启防护", link: "/zh/docs/onboarding" },
              ],
            },
            {
              text: "场景化防护方案",
              items: [
                { text: "路由怎么配，四套常用模板", link: "/zh/docs/configuration" },
                { text: "聊天、搜索和短信接口怎么防刷", link: "/zh/docs/api-shield" },
                { text: "搜索收录、IP 归属和网站过载", link: "/zh/docs/bots-and-geoip" },
              ],
            },
            {
              text: "兼容性与架构参考",
              items: [
                { text: "部署和使用中的常见问题", link: "/zh/docs/faq" },
                { text: "浏览器验证是怎么工作的？", link: "/zh/docs/security-model" },
              ],
            },
          ],
        },
        outline: { label: "本页目录", level: [2, 3] },
        docFooter: { prev: "上一篇", next: "下一篇" },
        darkModeSwitchLabel: "主题外观",
        lightModeSwitchTitle: "切换至浅色模式",
        darkModeSwitchTitle: "切换至深色模式",
        sidebarMenuLabel: "目录菜单",
        returnToTopLabel: "返回顶部",
        langMenuLabel: "切换语言",
        skipToContentLabel: "跳至正文",
      },
    },
  },
});
