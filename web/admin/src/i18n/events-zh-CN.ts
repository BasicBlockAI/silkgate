import { zhCnPublicEventLabels } from "./showcase-shared";

export const eventLabels = {
  ...zhCnPublicEventLabels,
  verifyDetails: {
    verify_rate_limited: "触发子网验证请求频率限制",
    malformed_submission: "验证提交数据包格式异常",
    token_invalid_or_tls_mismatch: "验证令牌无效，或提交时 TLS 连接特征发生变化",
    token_expired: "超出验证有效时间窗口（无感 10 秒 / 点击 2 分钟）",
    nonce_replayed: "一次性验证随机数已被使用（拦截重放提交）",
    vm_proof_invalid: "多态 WASM 微虚拟机加密证明校验未通过",
    tls_ua_contradiction: "TLS 握手特征与宣称的浏览器 User-Agent 不一致",
    automation_webdriver: "检测到 WebDriver 浏览器自动化控制特征",
    worker_env_mismatch: "主线程与 WebWorker 子线程环境不一致（疑似反检测注入）",
    worker_unavailable: "WebWorker 子线程不可用或受严格策略限制，已升档验证",
    software_webgl_gpu: "检测到无头软件渲染虚拟显卡（SwiftShader / llvmpipe）或缺失 WebGL",
    webgl_shader_mismatch: "WebGL 着色器浮点精度与显卡声明矛盾",
    cdp_devtools_attached: "检测到浏览器调试协议活动（F12 开发者工具开启或 CDP 自动化）",
    layout_geometry_anomaly: "Shadow DOM 亚像素排版几何校验异常（疑似非真实浏览器引擎）",
    checkbox_telemetry_missing: "点击验证提交缺失交互遥测数据",
    checkbox_pow_invalid: "17 位非对称点击算力锁校验未通过",
    untrusted_synthetic_event: "拦截脚本伪造的非信任点击事件（isTrusted 为 false）",
    timing_bounds_anomaly: "点击反应耗时或按压停留时长超出人类生理范围",
    kinematics_dead_center_or_linear: "点击轨迹异常（零前驱靶心瞬移或机械匀速直线移动）",
    trajectory_replayed: "拦截重复重放的鼠标/触控轨迹哈希",
  },
};
