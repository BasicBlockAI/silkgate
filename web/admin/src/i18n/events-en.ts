import { enPublicEventLabels } from "./showcase-shared";

export const eventLabels = {
  ...enPublicEventLabels,
  verifyDetails: {
    verify_rate_limited: "Exceeded per-subnet verification rate limit",
    malformed_submission: "Malformed verification payload",
    token_invalid_or_tls_mismatch: "Invalid token or TLS connection profile changed mid-check",
    token_expired: "Challenge expired outside time window (10s silent / 2m checkbox)",
    nonce_replayed: "Single-use challenge nonce was already consumed (replay blocked)",
    vm_proof_invalid: "Polymorphic WASM micro-VM cryptographic proof mismatch",
    tls_ua_contradiction: "TLS handshake traits contradict claimed browser User-Agent",
    automation_webdriver: "Browser automation flag (navigator.webdriver) detected",
    worker_env_mismatch: "Main window and WebWorker hardware/navigator traits differ (stealth patch)",
    worker_unavailable: "Inline Blob WebWorker unavailable or blocked by strict policy",
    software_webgl_gpu: "Headless software WebGL rasterizer (SwiftShader / llvmpipe) or missing GPU",
    webgl_shader_mismatch: "WebGL 4×4 shader float precision contradicts reported GPU",
    cdp_devtools_attached: "DevTools / CDP runtime inspection active (F12 open or CDP automation)",
    layout_geometry_anomaly: "Sub-pixel Shadow DOM Flexbox layout failed native engine invariant",
    checkbox_telemetry_missing: "Checkbox verification submitted without pointer/keyboard interaction data",
    checkbox_pow_invalid: "17-bit asymmetric checkbox preimage puzzle invalid",
    untrusted_synthetic_event: "Synthetic untrusted DOM click (Event.isTrusted === false)",
    timing_bounds_anomaly: "Superhuman click reaction or unnatural press dwell timing",
    kinematics_dead_center_or_linear: "Zero-trajectory bullseye click or mechanical collinear cursor path",
    trajectory_replayed: "Replayed identical pointer gesture trajectory hash",
  },
};
