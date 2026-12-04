/* Telemetry capture bench - vanilla JS dashboard */
"use strict";

const $ = (id) => document.getElementById(id);

const els = {
  liveDot: $("live-dot"), udpStatus: $("udp-status"), clock: $("clock"),
  cfgN: $("cfg-n"), cfgM: $("cfg-m"), cfgS: $("cfg-s"), cfgL: $("cfg-l"),
  cfgSize: $("cfg-size"), cfgUdp: $("cfg-udp"),
  helpN: $("help-n"), helpM: $("help-m"),
  banner: $("banner"),
  statTotal: $("stat-total"), statRolling: $("stat-rolling"), statRollingN: $("stat-rolling-n"),
  statUsed: $("stat-used"), statReserved: $("stat-reserved"), statHeadroom: $("stat-headroom"),
  statSealUsed: $("stat-seal-used"), statSealLimit: $("stat-seal-limit"),
  slotText: $("slot-text"), segUsed: $("seg-used"), segReserved: $("seg-reserved"),
  legendUsed: $("legend-used"), legendReserved: $("legend-reserved"), legendFree: $("legend-free"),
  legendSeal: $("legend-seal"),
  rejectionNote: $("rejection-note"),
  btnCapture: $("btn-capture"), captureHint: $("capture-hint"),
  senderForm: $("sender-form"), sendCount: $("send-count"), sendInterval: $("send-interval"),
  sendSize: $("send-size"), sendJump: $("send-jump"), btnSend: $("btn-send-sample"),
  sampleStatus: $("sample-status"),
  rollingTbody: $("rolling-tbody"), rollingMeta: $("rolling-meta"),
  capturesTbody: $("captures-tbody"),
};

let bannerTimer = null;
function showBanner(kind, text, stickyMs = 6000) {
  els.banner.className = `banner banner-${kind}`;
  els.banner.textContent = text;
  if (bannerTimer) clearTimeout(bannerTimer);
  if (stickyMs > 0) {
    bannerTimer = setTimeout(() => els.banner.classList.add("hidden"), stickyMs);
  }
}
function hideBanner() { els.banner.classList.add("hidden"); }

function escapeHtml(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

function fmtTime(ts) {
  if (!ts) return "–";
  const d = new Date(ts * 1000);
  const p = (n, l = 2) => String(n).padStart(l, "0");
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
}

function fmtBytes(n) {
  if (n == null) return "–";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

async function api(path, options = {}) {
  const resp = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  let body = null;
  try { body = await resp.json(); } catch (_) { /* non-json */ }
  return { ok: resp.ok, status: resp.status, body };
}

function renderConfig(cfg) {
  els.cfgN.textContent = cfg.n_history;
  els.cfgM.textContent = cfg.m_post;
  els.cfgS.textContent = cfg.slot_total;
  els.cfgL.textContent = cfg.seal_limit;
  els.cfgSize.textContent = cfg.packet_size;
  els.cfgUdp.textContent = `${cfg.udp_port}`;
  els.helpN.textContent = cfg.n_history;
  els.helpM.textContent = cfg.m_post;
  if (!els.sendSize.value) els.sendSize.value = cfg.packet_size;
}

function renderStats(stats) {
  const cfg = stats.config;
  renderConfig(cfg);

  els.statTotal.textContent = stats.total_received;
  els.statRolling.textContent = stats.rolling_count;
  els.statRollingN.textContent = `/ ${cfg.n_history}`;
  els.statUsed.textContent = stats.used_slots;
  els.statReserved.textContent = stats.reserved_slots;
  els.statSealUsed.textContent = stats.seal_used;
  els.statSealLimit.textContent = `/ ${stats.seal_limit}`;
  els.statHeadroom.textContent = stats.admission_headroom;

  const S = cfg.slot_total;
  const usedPct = Math.min(100, (stats.used_slots / S) * 100);
  const reservedPct = Math.min(100 - usedPct, (stats.reserved_slots / S) * 100);
  els.segUsed.style.width = `${usedPct}%`;
  els.segReserved.style.width = `${reservedPct}%`;
  els.slotText.textContent = `已用 ${stats.used_slots} / 预留 ${stats.reserved_slots} / 总槽 ${S}`;
  els.legendUsed.textContent = stats.used_slots;
  els.legendReserved.textContent = stats.reserved_slots;
  els.legendFree.textContent = stats.free_slots;
  els.legendSeal.textContent = `${stats.seal_available} 可用 / ${stats.seal_limit}`;

  if (stats.last_rejection) {
    const r = stats.last_rejection;
    els.rejectionNote.textContent =
      `最近拒绝 #${stats.rejected_count}：${r.reason} @ ${fmtTime(r.at)}`;
  } else {
    els.rejectionNote.textContent = stats.rejected_count ? `累计拒绝 ${stats.rejected_count} 次` : "";
  }

  // rolling table (newest first)
  const rows = [...stats.rolling].reverse();
  els.rollingMeta.textContent = `当前 ${stats.rolling_count}/${cfg.n_history}，最新在上`;
  if (!rows.length) {
    els.rollingTbody.innerHTML = `<tr><td colspan="5" class="empty">尚无报文，先用左侧样例发送器发一批。</td></tr>`;
  } else {
    els.rollingTbody.innerHTML = rows.map((p, i) => `
      <tr>
        <td class="mono" style="color:#7488a8">${i + 1}</td>
        <td class="seq-cell">${p.seq ? "#" + p.seq : "（非样例）"}</td>
        <td class="mono">${p.size} B</td>
        <td class="mono" style="font-size:12px">${escapeHtml(p.src)}</td>
        <td class="mono" style="font-size:12px">${fmtTime(p.ts)}</td>
      </tr>`).join("");
  }

  renderCaptures(stats.captures);

  // capture button hint
  if (stats.rolling_count < cfg.n_history) {
    els.captureHint.textContent =
      `历史不足：滚动窗口 ${stats.rolling_count}/${cfg.n_history}，再收 ${cfg.n_history - stats.rolling_count} 包即可抓包。`;
    els.captureHint.className = "action-hint flash-err";
  } else if (stats.seal_available < 1) {
    els.captureHint.textContent =
      `封盘名额已满：${stats.seal_used}/${stats.seal_limit} 个抓包正在收包或生成 PCAP，点击将被拒绝；等待其中一份生成成功或失败归还名额。`;
    els.captureHint.className = "action-hint flash-err";
  } else if (stats.admission_headroom < cfg.m_post) {
    els.captureHint.textContent =
      `历史已齐、封盘名额可用（${stats.seal_available}/${cfg.seal_limit}），但槽位余量不足：准入余量 ${stats.admission_headroom} < 本次 M=${cfg.m_post}，点击将被拒绝（可删除已完成抓包或调大 S 后重启）。`;
    els.captureHint.className = "action-hint flash-err";
  } else {
    const active = stats.collecting_count + stats.sealing_count;
    els.captureHint.textContent = active
      ? `历史已齐，可再次点击发起重叠抓包；当前 ${stats.collecting_count} 个收包中、${stats.sealing_count} 个生成中，封盘名额 ${stats.seal_available}/${cfg.seal_limit} 可用。`
      : `准备就绪：点击即冻结最近 N 包并续收 M 包（封盘名额 ${stats.seal_available}/${cfg.seal_limit} 可用）。`;
    els.captureHint.className = "action-hint";
  }
}

const statusMeta = {
  collecting: { badge: "badge-collecting", label: "收包中" },
  sealing: { badge: "badge-sealing", label: "生成中" },
  completed: { badge: "badge-completed", label: "可下载" },
  failed: { badge: "badge-failed", label: "生成失败" },
};

function renderCaptures(captures) {
  if (!captures.length) {
    els.capturesTbody.innerHTML = `<tr><td colspan="7" class="empty">还没有抓包记录。</td></tr>`;
    return;
  }
  els.capturesTbody.innerHTML = captures.map((c) => {
    const meta = statusMeta[c.status] || { badge: "", label: c.status };
    let status = `<span class="badge ${meta.badge}">${meta.label}</span>`;
    if (c.status === "failed" && c.error) {
      status += `<div class="row-error" title="${escapeHtml(c.error)}">${escapeHtml(c.error)}</div>`;
    }
    let progress;
    if (c.status === "collecting") {
      progress = `<span class="mini-progress"><i style="width:${Math.round(c.progress * 100)}%"></i></span>
         <span class="progress-text">${c.collected}/${c.m_post}</span>`;
    } else if (c.status === "sealing") {
      progress = `<span class="mini-progress sealing"><i style="width:100%"></i></span>
         <span class="progress-text">M=${c.m_post} 已收齐，正在生成</span>`;
    } else {
      progress = `<span class="progress-text">${c.n_history}+${c.m_post}=${c.total_packets} 包</span>`;
    }
    let actions;
    if (c.can_download) {
      actions = `<div class="row-actions">
           <a class="btn btn-sm btn-download" href="${c.download_url}" download="${escapeHtml(c.pcap_name)}">⬇ 下载 PCAP</a>
           <button class="btn btn-sm btn-delete" data-delete="${c.id}">删除</button>
         </div>`;
    } else if (c.status === "failed") {
      actions = `<div class="row-actions">
           <button class="btn btn-sm btn-delete" data-delete="${c.id}">删除</button>
         </div>`;
    } else {
      actions = `<div class="row-actions">
           <button class="btn btn-sm btn-delete" data-delete="${c.id}" disabled title="收包/生成中，完成后可删除">删除</button>
         </div>`;
    }
    return `
      <tr>
        <td class="mono">#${String(c.number).padStart(3, "0")}<br><span style="color:#64789c;font-size:11px">${c.id.slice(0, 8)}</span></td>
        <td>${status}</td>
        <td class="mono">N=${c.n_history} + M=${c.m_post}</td>
        <td>${progress}</td>
        <td class="mono" style="font-size:12px">${fmtTime(c.created_at)}</td>
        <td class="mono">${c.status === "completed" ? fmtBytes(c.pcap_size) : "–"}</td>
        <td>${actions}</td>
      </tr>`;
  }).join("");

  els.capturesTbody.querySelectorAll("[data-delete]").forEach((btn) => {
    btn.addEventListener("click", () => deleteCapture(btn.dataset.delete, btn));
  });
}

async function refresh() {
  try {
    const r = await api("/api/stats");
    if (r.ok && r.body && r.body.ok) {
      renderStats(r.body.stats);
      els.liveDot.classList.remove("off");
      els.udpStatus.textContent = `UDP 接收中 · 端口 ${r.body.stats.config.udp_port}`;
    } else {
      els.liveDot.classList.add("off");
      els.udpStatus.textContent = "状态获取失败";
    }
  } catch (_) {
    els.liveDot.classList.add("off");
    els.udpStatus.textContent = "无法连接网页服务";
  }
}

async function createCapture() {
  els.btnCapture.disabled = true;
  try {
    const r = await api("/api/captures", { method: "POST", body: JSON.stringify({}) });
    if (r.ok && r.body && r.body.ok) {
      const c = r.body.capture;
      showBanner("ok",
        `已受理抓包 #${String(c.number).padStart(3, "0")}：冻结最近 ${c.n_history} 包历史，继续接收 ${c.m_post} 包后在后台生成 PCAP。`, 4000);
    } else {
      const b = r.body || {};
      const reasonText = b.reason === "HISTORY_INSUFFICIENT" ? "历史不足，已拒绝"
        : b.reason === "SEAL_FULL" ? "封盘名额已满，已拒绝"
        : b.reason === "SLOTS_FULL" ? "槽位不足，已拒绝" : "抓包被拒绝";
      showBanner("error", `【${reasonText}】${b.error || r.status}\n${b.details ? JSON.stringify(b.details, null, 0) : ""}`, 12000);
    }
  } catch (e) {
    showBanner("error", `请求失败：${e}`, 8000);
  } finally {
    els.btnCapture.disabled = false;
    await refresh();
  }
}

async function deleteCapture(id, btn) {
  if (!window.confirm("确定删除该抓包记录及其 PCAP？此操作不可恢复。")) return;
  if (btn) btn.disabled = true;
  try {
    const r = await api(`/api/captures/${encodeURIComponent(id)}`, { method: "DELETE" });
    if (r.ok && r.body && r.body.ok) {
      showBanner("ok", "抓包记录已删除。", 3500);
      if (r.body.stats) renderStats(r.body.stats);
    } else {
      showBanner("error", `删除失败：${(r.body || {}).error || r.status}`, 8000);
      if (btn) btn.disabled = false;
    }
  } catch (e) {
    showBanner("error", `删除请求失败：${e}`, 8000);
  }
}

async function sendSample(ev) {
  ev.preventDefault();
  const payload = {
    count: Number(els.sendCount.value) || 60,
    interval_ms: Number(els.sendInterval.value) || 0,
    size: Number(els.sendSize.value) || 128,
    jump_at: els.sendJump.value ? Number(els.sendJump.value) : null,
  };
  els.btnSend.disabled = true;
  els.sampleStatus.className = "action-hint";
  els.sampleStatus.textContent = "样例发送任务已提交…";
  try {
    const r = await api("/api/sample/send", { method: "POST", body: JSON.stringify(payload) });
    if (r.ok && r.body && r.body.ok) {
      const j = r.body.job;
      els.sampleStatus.textContent =
        `发送任务 ${j.id}：→ ${j.host}:${j.port}，${j.count} 包 × ${j.size}B，间隔 ${j.interval_ms}ms${j.jump_at ? `，第 ${j.jump_at} 包跳变` : ""}。`;
    } else {
      els.sampleStatus.className = "action-hint flash-err";
      els.sampleStatus.textContent = `发送失败：${(r.body || {}).error || r.status}`;
    }
  } catch (e) {
    els.sampleStatus.className = "action-hint flash-err";
    els.sampleStatus.textContent = `发送请求失败：${e}`;
  } finally {
    els.btnSend.disabled = false;
    refresh();
  }
}

function tickClock() {
  const d = new Date();
  const p = (n) => String(n).padStart(2, "0");
  els.clock.textContent = `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

els.btnCapture.addEventListener("click", createCapture);
els.senderForm.addEventListener("submit", sendSample);
tickClock();
setInterval(tickClock, 1000);
refresh();
setInterval(refresh, 1000);
