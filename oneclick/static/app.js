(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const ui = {
    modeChip: $("modeChip"), linkState: $("linkState"), linkStateText: $("linkStateText"),
    launchPanel: $("launchPanel"), elapsed: $("elapsed"), statusPill: $("statusPill"),
    statusLabel: $("statusLabel"), runId: $("runId"), headline: $("headline"), detail: $("detail"),
    errorBox: $("errorBox"), errorTitle: $("errorTitle"), errorHint: $("errorHint"),
    runButton: $("runButton"), buttonText: $("buttonText"), buttonSub: $("buttonSub"),
    actionGlyph: $("actionGlyph"), armCheck: $("armCheck"),
    deviceBadge: $("deviceBadge"), deviceBadgeText: $("deviceBadgeText"), deviceLink: $("deviceLink"),
    jbdPid: $("jbdPid"), sileoPid: $("sileoPid"), deviceNote: $("deviceNote"),
    checkCount: $("checkCount"), checkList: $("checkList"), preflightFoot: $("preflightFoot"),
    phaseCount: $("phaseCount"), engineTask: $("engineTask"), enginePos: $("enginePos"),
    engineHeartbeat: $("engineHeartbeat"), taskRail: $("taskRail"), timeline: $("timeline"),
    streamState: $("streamState"), streamStateText: $("streamStateText"), eventCount: $("eventCount"),
    terminal: $("terminal"), terminalEmpty: $("terminalEmpty"), terminalLines: $("terminalLines"),
    lastSeq: $("lastSeq"), copyLog: $("copyLog"), toast: $("toast"),
  };

  const app = {
    snapshot: null, events: [], filter: "key", clockOffset: 0, submitting: false,
    source: null, pollingTimer: null, pollBusy: false, seenMax: 0, toastTimer: null,
    streamLive: false, renderQueued: false,
  };

  const KIND_TAGS = {
    outer: "HOST", update: "ENGINE", native_log: "NATIVE", adopt: "ADOPT", heartbeat: "HEART",
    page: "PAGE", driver: "RSD", device: "DEVICE", verify: "VERIFY", phase: "SYSTEM",
    run_error: "ERROR", completion: "ENGINE", diag_log: "DIAG", raw: "RAW", preflight: "PRE",
    transport: "LINK", engine_error_text: "ERR.TEXT", mock_warmup: "MOCK",
  };
  const PHASE_STATE_LABEL = { pending: "等待", running: "进行中", passed: "通过", failed: "失败", skipped: "跳过" };
  const TASK_MIN = 5;
  const TASK_MAX = 12;

  function pad(value, width = 2) { return String(value).padStart(width, "0"); }

  function formatElapsed(ms) {
    const total = Math.max(0, Number(ms) || 0) / 1000;
    const minutes = Math.floor(total / 60);
    const seconds = total - minutes * 60;
    return `${pad(minutes)}:${seconds.toFixed(1).padStart(4, "0")}`;
  }

  function formatClock(iso) {
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) { return "--:--:--"; }
    return [date.getHours(), date.getMinutes(), date.getSeconds()].map((v) => pad(v)).join(":");
  }

  function shortRun(id) { return id ? String(id).slice(-13) : ""; }
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) { node.className = className; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }

  function showToast(message) {
    ui.toast.textContent = message;
    ui.toast.hidden = false;
    clearTimeout(app.toastTimer);
    app.toastTimer = setTimeout(() => { ui.toast.hidden = true; }, 3200);
  }

  function setLink(state, text) {
    ui.linkState.dataset.state = state;
    ui.linkStateText.textContent = text;
  }

  function setStream(state, text) {
    app.streamLive = state === "live";
    ui.streamState.dataset.state = state;
    ui.streamStateText.textContent = text;
  }

  function updateElapsed() {
    const snap = app.snapshot;
    const run = snap && snap.run;
    if (!run || !run.started_at) { ui.elapsed.textContent = "00:00.0"; return; }
    const start = Date.parse(run.started_at);
    const end = run.finished_at ? Date.parse(run.finished_at) : (Date.now() + app.clockOffset);
    ui.elapsed.textContent = formatElapsed(Math.max(0, end - start));
  }

  function updateButton() {
    const snap = app.snapshot;
    if (!snap) { ui.runButton.disabled = true; return; }
    const state = snap.state;
    let label = snap.button_text || "一键越狱";
    let sub = "等待就绪";
    let glyph = "→";
    if (state === "running") {
      label = "正在越狱";
      sub = "正在运行 · 请勿重复操作";
      glyph = "···";
    } else if (state === "success" || state === "jailbroken") {
      label = "已越狱";
      sub = "jailbreakd 已在运行 · 不会重复触发";
      glyph = "✓";
    } else if (state === "error") {
      const retry = Boolean(snap.run && snap.run.error && snap.run.error.retry_safe);
      label = retry ? "重试越狱" : "需人工处理";
      sub = retry ? "仅准备阶段可手动重试 · 尚未触发设备" : "内核阶段已锁定 · 请先检查设备";
      glyph = retry ? "↻" : "×";
    } else if (state === "idle") {
      if (!snap.can_run) {
        sub = !snap.device.reachable ? "等待设备连接" : "前置条件未就绪 · 点击查看原因";
      } else {
        sub = "单次点击 · 自动完成全流程";
      }
    } else {
      sub = "正在检查设备与前置条件";
    }
    if (app.submitting) {
      label = "正在提交";
      sub = "请求已发送，等待后端响应";
    }
    ui.buttonText.textContent = label;
    ui.buttonSub.textContent = sub;
    ui.actionGlyph.textContent = glyph;
    ui.runButton.disabled = !(snap.can_run && ui.armCheck.checked && !app.submitting);
    ui.runButton.setAttribute("aria-busy", state === "running" || app.submitting ? "true" : "false");
  }

  function renderStatus(snap) {
    ui.launchPanel.dataset.state = snap.state;
    ui.statusPill.dataset.state = snap.state;
    ui.statusLabel.textContent = snap.status_label || snap.state;
    ui.headline.textContent = snap.headline || "";
    ui.detail.textContent = snap.detail || "";
    ui.runId.textContent = snap.run ? `RUN ${shortRun(snap.run.id)} · ${snap.mode_label}` : snap.mode_label || "LOCAL OPERATOR";
    const error = snap.run && snap.run.error;
    if (snap.state === "error" && error) {
      ui.errorBox.hidden = false;
      ui.errorTitle.textContent = `${error.title} · ${error.retry_safe ? "准备阶段错误，可手动重试" : "已锁定自动重试"}`;
      ui.errorHint.textContent = error.hint || "请人工检查设备与日志。";
    } else {
      ui.errorBox.hidden = true;
      ui.errorTitle.textContent = "";
      ui.errorHint.textContent = "";
    }
    ui.modeChip.textContent = snap.mode === "mock" ? "MOCK · 本地演示" : "REAL · 实机模式";
    ui.modeChip.classList.toggle("is-mock", snap.mode === "mock");
    if (snap.mode === "mock") { setLink("mock", "模拟已连接"); }
    else { setLink("online", "后端在线"); }
    renderElapsedOnly(snap);
    updateButton();
  }

  function renderElapsedOnly(snap) {
    const run = snap && snap.run;
    if (!run || !run.started_at) { ui.elapsed.textContent = "00:00.0"; return; }
    const start = Date.parse(run.started_at);
    const end = run.finished_at ? Date.parse(run.finished_at) : (Date.now() + app.clockOffset);
    ui.elapsed.textContent = formatElapsed(Math.max(0, end - start));
  }

  function renderDevice(snap) {
    const d = snap.device || {};
    let badgeState = "checking";
    let badgeText = "检查中";
    if (!d.checking) {
      if (d.jailbroken) { badgeState = "jailbroken"; badgeText = "已越狱"; }
      else if (d.reachable) { badgeState = "online"; badgeText = "在线"; }
      else { badgeState = "offline"; badgeText = "未连接"; }
    }
    if (snap.state === "success" && d.jailbroken) { badgeState = "success"; }
    ui.deviceBadge.dataset.state = badgeState;
    ui.deviceBadgeText.textContent = badgeText;
    if (d.checking) { ui.deviceLink.textContent = "读取中"; }
    else if (!d.reachable) { ui.deviceLink.textContent = "不可达"; }
    else { ui.deviceLink.textContent = snap.mode === "mock" ? "MOCK 在线" : "RSD 只读"; }
    ui.jbdPid.textContent = d.jailbreakd_pid != null ? `PID ${d.jailbreakd_pid}` : "未出现";
    ui.jbdPid.classList.toggle("is-present", d.jailbreakd_pid != null);
    ui.sileoPid.textContent = d.sileo_pid != null ? `PID ${d.sileo_pid}` : "未出现";
    ui.sileoPid.classList.toggle("is-present", d.sileo_pid != null);
    if (snap.mode === "mock") {
      ui.deviceNote.textContent = "MOCK 演示进程由本地场景提供，不代表真实设备读数。";
    } else if (d.checking) {
      ui.deviceNote.textContent = "正在执行只读进程探测，不向设备写入任何内容。";
    } else if (d.reachable) {
      ui.deviceNote.textContent = `只读进程列表 · 共 ${d.total_processes ?? "?"} 个进程 · pymobiledevice3`;
    } else {
      ui.deviceNote.textContent = d.error ? `进程探测失败：${d.error}` : "尚未读取到设备进程。";
    }
  }

  function renderPreflight(snap) {
    const pf = snap.preflight;
    if (!pf || !Array.isArray(pf.checks)) {
      ui.checkCount.textContent = "检查中";
      ui.checkCount.classList.remove("is-ready");
      ui.checkList.replaceChildren();
      const li = el("li", "check-row is-loading");
      li.append(el("span", "check-mark"));
      const copy = el("span");
      copy.append(el("strong", "", "正在读取前置条件"), el("small", "", "候选哈希、RSD 配置与远端暂存状态"));
      li.append(copy);
      ui.checkList.append(li);
      return;
    }
    const checks = pf.checks;
    const passed = checks.filter((c) => c && c.ok).length;
    ui.checkCount.textContent = pf.ready ? "全部通过" : `${passed} / ${checks.length} 通过`;
    ui.checkCount.classList.toggle("is-ready", Boolean(pf.ready));
    ui.checkList.replaceChildren();
    for (const check of checks) {
      if (!check) { continue; }
      const li = el("li", `check-row ${check.ok ? "is-ok" : "is-fail"}`);
      li.append(el("span", "check-mark"));
      const copy = el("span");
      copy.append(el("strong", "", check.label || check.id), el("small", "", check.detail || ""));
      li.append(copy);
      ui.checkList.append(li);
    }
    if (snap.mode === "mock") {
      ui.preflightFoot.textContent = "模拟模式不访问上游或设备；所有检查均为本地演示。";
    } else if (pf.ready) {
      ui.preflightFoot.textContent = `最近校验 ${formatClock(pf.checked_at)} · 只读检查，不上传或部署载荷。`;
    } else {
      ui.preflightFoot.textContent = `最近校验 ${formatClock(pf.checked_at)} · 修复阻塞项后再点击主按钮；不会回退到官方基线。`;
    }
  }

  function renderEngine(snap) {
    const e = snap.engine || {};
    const phaseEngine = (snap.phases || []).find((p) => p.id === "engine");
    const finalSuccess = (snap.state === "success" || snap.state === "jailbroken") && snap.run && snap.run.result && !snap.run.result.already_jailbroken;
    let taskText = "等待外层宿主";
    if (finalSuccess) { taskText = "Engine 链路已完成"; }
    else if (e.position > 0) { taskText = `${e.task_zh || "Engine 任务"} · Task ${e.position}/${e.count}`; }
    else if (e.seen) { taskText = "Engine 已连接 · 等待任务进度"; }
    else if (phaseEngine && phaseEngine.state === "running") { taskText = "Engine 启动中"; }
    else if (phaseEngine && phaseEngine.state === "failed") { taskText = "Engine 阶段失败"; }
    ui.engineTask.textContent = taskText;
    ui.enginePos.textContent = e.position > 0 ? `${pad(e.position)} / ${e.count || 12}` : "-- / 12";
    ui.engineHeartbeat.textContent = e.last_heartbeat_at ? `心跳 ${formatClock(e.last_heartbeat_at)}` : "无心跳";
    ui.taskRail.replaceChildren();
    for (let task = TASK_MIN; task <= TASK_MAX; task += 1) {
      let status = "pending";
      if (finalSuccess) { status = "done"; }
      else if (e.position > 0) {
        if (task < e.position) { status = "done"; }
        else if (task === e.position) {
          if (phaseEngine && phaseEngine.state === "failed") { status = "failed"; }
          else if (e.completed && task < 12) { status = "done"; }
          else if (e.status === 1 && task < 12) { status = "done"; }
          else { status = "active"; }
        }
      }
      const item = el("div", "task-step");
      item.dataset.state = status;
      item.title = `Task ${task}`;
      item.setAttribute("aria-label", `Task ${task} ${status}`);
      item.append(el("i"), el("small", "", String(task)));
      ui.taskRail.append(item);
    }
  }

  function renderTimeline(snap) {
    ui.timeline.replaceChildren();
    let passed = 0;
    (snap.phases || []).forEach((phase, index) => {
      if (phase.state === "passed") { passed += 1; }
      const li = el("li", "phase-item");
      li.dataset.state = phase.state;
      const idx = el("span", "phase-index");
      idx.append(el("span", "", pad(index + 1)));
      const body = el("div", "phase-body");
      const titleRow = el("div", "phase-title-row");
      titleRow.append(el("span", "phase-title", phase.label), el("span", "phase-tag", phase.tag || ""));
      body.append(titleRow, el("small", "phase-detail", phase.detail || ""));
      li.append(idx, body, el("span", "phase-state", PHASE_STATE_LABEL[phase.state] || phase.state));
      ui.timeline.append(li);
    });
    ui.phaseCount.textContent = `${passed} / ${(snap.phases || []).length || 6}`;
    renderEngine(snap);
  }

  function eventTag(event) {
    return KIND_TAGS[event.kind] || String(event.kind || "EVENT").toUpperCase().slice(0, 9);
  }

  function visibleEvents() {
    if (app.filter === "all") { return app.events; }
    return app.events.filter((e) => e.visibility === "key" || e.level === "error");
  }

  function renderTerminal(snap, forceScroll) {
    const previousSeen = app.seenMax;
    const all = app.events;
    const filtered = visibleEvents();
    ui.terminalEmpty.hidden = all.length > 0;
    const nearBottom = forceScroll || (ui.terminal.scrollHeight - ui.terminal.scrollTop - ui.terminal.clientHeight < 54);
    ui.terminalLines.replaceChildren();
    if (all.length > 0 && filtered.length === 0) {
      ui.terminalLines.append(el("div", "log-filter-empty", "当前过滤条件下暂无关键事件。切换到“全部原始”可查看心跳、原始探针与诊断日志。"));
    }
    for (const event of filtered) {
      const line = el("div", `log-line${event.seq > previousSeen ? " is-new" : ""}`);
      line.dataset.level = event.level || "info";
      line.dataset.kind = event.kind || "event";
      const time = el("span", "log-time", formatElapsed(event.elapsed_ms || 0));
      const tag = el("span", "log-tag", eventTag(event));
      if (event.raw_code !== undefined && event.raw_code !== null) { tag.title = `probe code ${event.raw_code}`; }
      const message = el("span", "log-msg", event.message || "");
      line.append(time, tag, message);
      ui.terminalLines.append(line);
    }
    app.seenMax = Math.max(previousSeen, snap.last_event_seq || 0);
    ui.eventCount.textContent = `${snap.event_count || 0} EVENTS`;
    ui.lastSeq.textContent = `SEQ ${snap.last_event_seq || 0}`;
    if (filtered.length > 0 && nearBottom) { ui.terminal.scrollTop = ui.terminal.scrollHeight; }
  }

  function renderCopy() {
    const lines = visibleEvents().map((e) => `[${formatElapsed(e.elapsed_ms || 0)}] [${eventTag(e)}] ${e.message || ""}`);
    return lines.join("\n");
  }

  function renderAll(forceScroll) {
    const snap = app.snapshot;
    if (!snap) { return; }
    app.clockOffset = Date.parse(snap.server_time) - Date.now();
    renderStatus(snap);
    renderDevice(snap);
    renderPreflight(snap);
    renderTimeline(snap);
    renderTerminal(snap, forceScroll);
  }

  function applySnapshot(snap, resetEvents) {
    if (!snap || typeof snap !== "object") { return; }
    const incoming = Array.isArray(snap.events) ? snap.events : [];
    if (resetEvents) {
      app.events = incoming.slice();
      app.seenMax = app.events.reduce((m, e) => Math.max(m, e.seq || 0), Math.max(0, (snap.last_event_seq || 0) - incoming.length));
    } else {
      const known = new Set(app.events.map((e) => e.seq));
      for (const event of incoming) {
        if (!known.has(event.seq)) { app.events.push(event); known.add(event.seq); }
      }
      if (app.events.length > 900) { app.events = app.events.slice(-900); }
    }
    const firstPaint = app.snapshot === null;
    app.snapshot = snap;
    renderAll(firstPaint || resetEvents);
  }

  async function fetchState() {
    if (app.pollBusy) { return; }
    app.pollBusy = true;
    try {
      const response = await fetch("/api/state", { cache: "no-store", headers: { "Accept": "application/json" } });
      if (!response.ok) { throw new Error(`HTTP ${response.status}`); }
      const snap = await response.json();
      if (snap && snap.ok) { applySnapshot(snap, true); }
      if (!app.streamLive) { setStream("retry", "SSE RETRY · POLLING"); }
    } catch (error) {
      if (!app.snapshot) { setLink("offline", "后端离线"); }
      if (!app.streamLive) { setStream("retry", "SSE RETRY · POLLING"); }
    } finally {
      app.pollBusy = false;
    }
  }

  function startPolling() {
    if (app.pollingTimer !== null) { return; }
    app.pollingTimer = setInterval(fetchState, 1100);
  }
  function stopPolling() {
    if (app.pollingTimer !== null) { clearInterval(app.pollingTimer); app.pollingTimer = null; }
  }

  function connectStream() {
    if (!("EventSource" in window)) { startPolling(); return; }
    if (app.source) { app.source.close(); }
    const source = new EventSource("/api/events");
    app.source = source;
    source.onopen = () => {
      setStream("live", "SSE LIVE");
      stopPolling();
    };
    source.onmessage = (message) => {
      try {
        const payload = JSON.parse(message.data);
        if (payload && payload.type === "state" && payload.state && payload.state.ok) {
          applySnapshot(payload.state, Boolean(payload.reset));
          setStream("live", "SSE LIVE");
        }
      } catch (error) { /* a later poll/reconnect will resync */ }
    };
    source.onerror = () => {
      setStream("retry", "SSE RETRY · POLLING");
      startPolling();
    };
  }

  ui.armCheck.addEventListener("change", () => {
    updateButton();
  });

  document.querySelectorAll(".filter-btn").forEach((button) => {
    button.addEventListener("click", () => {
      app.filter = button.dataset.filter === "all" ? "all" : "key";
      document.querySelectorAll(".filter-btn").forEach((b) => {
        b.setAttribute("aria-pressed", b === button ? "true" : "false");
      });
      if (app.snapshot) { renderTerminal(app.snapshot, true); }
    });
  });

  ui.copyLog.addEventListener("click", async () => {
    const text = renderCopy();
    if (!text) { showToast("当前没有可复制的日志。"); return; }
    try {
      await navigator.clipboard.writeText(text);
      showToast(`已复制 ${visibleEvents().length} 条日志。`);
    } catch (error) {
      const area = document.createElement("textarea");
      area.value = text;
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      let ok = false;
      try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
      area.remove();
      showToast(ok ? "已复制当前日志。" : "复制失败，请手动选择终端文本。");
    }
  });

  ui.runButton.addEventListener("click", async () => {
    if (ui.runButton.disabled || app.submitting) { return; }
    if (!ui.armCheck.checked) { showToast("请先勾选设备归属与授权确认。"); return; }
    app.submitting = true;
    updateButton();
    try {
      const response = await fetch("/api/run", {
        method: "POST",
        headers: { "Content-Type": "application/json", "Accept": "application/json" },
        body: JSON.stringify({ confirm: true }),
      });
      let data = null;
      try { data = await response.json(); } catch (error) { data = null; }
      if (!response.ok || !data || !data.ok) {
        showToast((data && data.error && data.error.message) || `请求失败（HTTP ${response.status}）。`);
      } else if (!data.accepted) {
        showToast(data.reason === "already_running" ? "任务已在运行，没有重复触发。" : "设备已越狱，没有重复触发。");
      }
      await fetchState();
    } catch (error) {
      showToast("无法连接本地后端，请确认服务仍在运行。");
    } finally {
      app.submitting = false;
      updateButton();
    }
  });

  setInterval(updateElapsed, 100);
  connectStream();
  fetchState();
})();
