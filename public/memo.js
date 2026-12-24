/* 备忘录 */
const ST = ["计划", "执行", "复盘", "迭代"];
const COL = ["var(--c0)", "var(--c1)", "var(--c2)", "var(--c3)"];
const TABS = [["today", "今日"], ["notes", "备忘"], ["jzfd", "JZFD 循环"], ["rec", "回顾"]];
const TPL = {
  "空白": {},
  "学习": { goal: "掌握一个具体的知识或技能", metric: "能独立完成一个小练习", steps: "列出学习清单\n每天学习 30 分钟\n做一次自测" },
  "健身": { goal: "养成每周运动的节奏", metric: "每周运动 3 次，持续 4 周", steps: "定好每周运动的时间\n准备好装备\n每次运动后打卡" },
  "项目": { goal: "按期交付一个小项目", metric: "达到可演示的状态", steps: "拆分任务并排优先级\n完成核心部分\n自测并修复问题" },
  "习惯": { goal: "把一个小习惯坚持下来", metric: "连续做 21 天", steps: "定下固定的触发时间\n把动作缩到 5 分钟内\n每天记录一次" }
};
let db = norm(), tab = "today", openId = null, flt = "act", timer, dirty = false, ver = 0, base = null, chain = Promise.resolve();

const lines = t => String(t || "").split("\n").map(s => s.trim()).filter(Boolean);
const dd = d => Math.round((new Date(d + "T00:00:00") - new Date(new Date().toDateString())) / 864e5);
const getC = id => db.cycles.find(x => x.id === Number(id));
function norm(d) {
  const o = Array.isArray(d) ? { notes: d } : (d || {});
  o.v = 3; o.notes = o.notes || []; o.dlog = o.dlog || [];
  o.cycles = (o.cycles || []).map(c => Object.assign({ pri: "中", tag: "", carry: true, logs: [], history: [], steps: [] }, c));
  return o;
}

/* ---------- 保存（停止操作 1 秒后合并成一次写入） ---------- */
function setStat(t) { $("#stat").textContent = t; }
function touch() { dirty = true; setStat("待保存…"); clearTimeout(timer); timer = setTimeout(() => flush(), 1000); }
// 保存和拉取排队执行，避免自己和自己冲突
const queue = fn => chain = chain.then(fn).catch(() => {});
const flush = keep => queue(() => save(keep));
const copy = o => JSON.parse(JSON.stringify(o));
async function fetchNotes() {
  const r = await fetch("/api/notes", { headers: AH() });
  if (r.status === 401) { clearAuth(); location.reload(); }
  if (!r.ok) throw new Error("加载失败");
  return { v: Number(r.headers.get("X-Version")), data: norm(await r.json()) };
}
// 三方合并：只有一边改过就取改过的；两边都改了同一条，保留云端版本，本机版本另存为副本
function mergeList(b, m, t) {
  const map = a => new Map(a.map(x => [x.id, x])), B = map(b), M = map(m), T = map(t), s = JSON.stringify, out = [];
  let n = Date.now();
  for (const id of new Set([...m.filter(x => !T.has(x.id)), ...t].map(x => x.id))) {
    const o = B.get(id), x = M.get(id), y = T.get(id);
    if (s(x) === s(o)) { if (y) out.push(y); }
    else if (s(y) === s(o) || s(x) === s(y)) { if (x) out.push(x); }
    else if (x && y) {
      const c = copy(x); c.id = n++;
      if (c.title !== undefined) c.title += "（冲突副本）"; else c.t += "（冲突副本）";
      out.push(y, c);
    } else out.push(x || y);
  }
  return out;
}
async function save(keep) {
  if (!dirty) return;
  dirty = false; clearTimeout(timer); setStat("保存中…");
  let merged = false;
  try {
    for (let i = 0; i < 3; i++) {
      const sent = JSON.stringify(db);
      const r = await fetch("/api/notes", { method: "PUT", headers: Object.assign({ "X-Base-Version": ver }, AH()), body: sent, keepalive: !!keep && sent.length < 20000 });
      if (r.status === 401) { clearAuth(); alert("登录已过期，请重新登录"); location.reload(); return; }
      if (r.status === 403) return setStat("没有备忘录权限，未保存");
      if (r.ok) { ver = (await r.json()).v; base = JSON.parse(sent); return setStat(merged ? "已合并其他设备的修改" : "已保存"); }
      if (r.status !== 409) break;
      const d = await fetchNotes(), theirs = copy(d.data);
      db.notes = mergeList(base.notes, db.notes, d.data.notes);
      db.cycles = mergeList(base.cycles, db.cycles, d.data.cycles);
      db.dlog = d.data.dlog.concat(db.dlog.filter(x => !base.dlog.includes(x))).slice(-500);
      ver = d.v; base = theirs; merged = true; render();
    }
    dirty = true; setStat("保存失败，请重试");
  } catch { dirty = true; setStat("保存失败，请检查网络"); }
}
// 回到页面时拉取最新数据
async function pull() {
  if (dirty || !me || !me.perm.memo) return;
  const d = await fetchNotes();
  if (!dirty && d.v !== ver) { ver = d.v; db = d.data; base = copy(db); render(); }
}
document.addEventListener("visibilitychange", () => {
  if (document.hidden) return void flush(true);
  queue(pull);
});

/* ---------- 渲染 ---------- */
function render() {
  $("#tabs").innerHTML = TABS.map(([k, n]) => `<button data-a="tab" data-v="${k}" class="${tab === k ? "on" : ""}">${n}</button>`).join("");
  $("#view").innerHTML = { today: todayHTML, notes: notesHTML, jzfd: jzfdHTML, rec: recHTML }[tab]();
}
function dueTag(c) {
  if (!c.plan.due || c.archived) return "";
  const d = dd(c.plan.due);
  return `<span class="tag ${d < 0 ? "late" : ""}">${d < 0 ? "已逾期 " + -d + " 天" : d === 0 ? "今天截止" : "还剩 " + d + " 天"}</span>`;
}

/* 今日 */
function todayHTML() {
  const act = db.cycles.filter(c => !c.archived);
  const urgent = act.filter(c => c.plan.due && dd(c.plan.due) <= 3 && c.stage < 2).sort((a, b) => dd(a.plan.due) - dd(b.plan.due));
  const todo = [];
  act.filter(c => c.stage === 1).forEach(c => c.steps.forEach((s, i) => { if (!s.done) todo.push({ c, s, i }); }));
  const wait = act.filter(c => c.stage >= 2);
  const wk = db.dlog.filter(t => t > Date.now() - 7 * 864e5).length;
  const open = db.notes.filter(n => !n.done).length;
  const cyRow = c => `<div class="note" data-a="open2" data-id="${c.id}" style="cursor:pointer"><span><b>${esc(c.title)}</b> <span class="rd">${ST[c.stage]}阶段</span></span>${dueTag(c)}</div>`;
  let h = `<div class="msg">近 7 天完成 <b>${wk}</b> 个步骤，进行中的循环 <b>${act.length}</b> 个，未办备忘 <b>${open}</b> 条。</div>`;
  if (urgent.length) h += sec("即将截止", urgent.map(cyRow).join(""));
  if (todo.length) h += sec("现在可以做的步骤", todo.slice(0, 8).map(x => `<div class="note"><input type="checkbox" data-a="sdone" data-id="${x.c.id}" data-i="${x.i}"><span>${esc(x.s.t)} <span class="rd">${esc(x.c.title)}</span></span></div>`).join(""));
  if (wait.length) h += sec("等你复盘或迭代", wait.map(cyRow).join(""));
  if (!urgent.length && !todo.length && !wait.length) h += `<div class="empty">今天没有待推进的事。去 JZFD 循环里新建一件要做的事吧。</div>`;
  return h;
}

/* 备忘 */
function notesHTML() {
  const list = db.notes.map(n => `<li class="note">
    <input type="checkbox" data-a="ntoggle" data-id="${n.id}" ${n.done ? "checked" : ""}>
    <span class="${n.done ? "done" : ""}">${esc(n.t)}</span>
    <button class="link" data-a="n2c" data-id="${n.id}">转循环</button>
    <button class="link" data-a="nedit" data-id="${n.id}">改</button>
    <button class="link" data-a="ndel" data-id="${n.id}">删</button></li>`).join("");
  return `<div class="row"><input type="text" id="ntext" placeholder="写点什么"><button class="pri" data-a="nadd">添加</button></div>
    ${list ? `<ul>${list}</ul>` : `<div class="empty">还没有备忘，写下第一条吧。</div>`}`;
}

/* JZFD */
function jzfdHTML() {
  const L = db.cycles.filter(c => flt === "all" || (flt === "fin") === !!c.archived);
  const list = L.map(cycleHTML).join("");
  return `<p style="color:var(--mut);font-size:.9rem;margin-top:0">把一件事按 计划、执行、复盘、迭代 走一圈，再带着收获开启下一轮。</p>
    <div class="row"><input type="text" id="ctitle" placeholder="这一圈要推进什么事？"><select id="ctpl" aria-label="模板">${Object.keys(TPL).map(k => `<option>${k}</option>`).join("")}</select><button class="pri" data-a="cadd">新建</button></div>
    <div class="flt">${[["act", "进行中"], ["fin", "已完成"], ["all", "全部"]].map(([k, n]) => `<button data-a="flt" data-v="${k}" class="${flt === k ? "on" : ""}">${n}</button>`).join("")}</div>
    ${list || `<div class="empty">这里还没有循环。给想推进的事起个名字，选个模板，开始第一轮计划。</div>`}`;
}
function cycleHTML(c) {
  const open = c.id === openId, fin = c.archived;
  const nd = c.steps.filter(s => s.done).length, nt = c.steps.length;
  const s = COL[c.stage];
  const loop = `<div class="loop" style="--s:${s}">${ST.map((_, i) => `<i class="${i < c.stage || fin ? "p" : i === c.stage ? "c" : ""}"></i>`).join("")}</div>
    <div class="sn">${ST.map((n, i) => `<span class="${i === c.stage && !fin ? "c" : ""}">${n}</span>`).join("")}</div>`;
  return `<div class="cy"><div class="cy-h" data-a="copen" data-id="${c.id}">
    <div class="cy-t"><b>${esc(c.title)}</b>${c.pri === "高" ? `<span class="tag late">高优先</span>` : ""}${c.tag ? `<span class="tag">${esc(c.tag)}</span>` : ""}${dueTag(c)}${fin ? `<span class="tag">已完成</span>` : `<span class="rd">第 ${c.round} 轮</span>`}</div>${loop}</div>
    ${open ? `<div class="cy-b">${fin ? finHTML(c) : stageHTML(c, nd, nt)}${histHTML(c)}</div>` : ""}</div>`;
}
function stageHTML(c, nd, nt) {
  const id = c.id;
  if (c.stage === 0) return `
    <label>目标</label><textarea rows="2" data-f="plan.goal" data-id="${id}">${esc(c.plan.goal)}</textarea>
    <label>成功标准（怎样算做到了）</label><textarea rows="2" data-f="plan.metric" data-id="${id}">${esc(c.plan.metric)}</textarea>
    <div class="two"><div><label>截止日期</label><input type="date" data-f="plan.due" data-id="${id}" value="${esc(c.plan.due)}"></div>
    <div><label>优先级</label><select data-f="pri" data-id="${id}">${["高", "中", "低"].map(p => `<option ${c.pri === p ? "selected" : ""}>${p}</option>`).join("")}</select></div></div>
    <label>分类标签（可选）</label><input type="text" data-f="tag" data-id="${id}" value="${esc(c.tag)}" placeholder="如：工作、学习、生活">
    <label>行动步骤（每行一条）</label><textarea rows="4" data-f="plan.stepsText" data-id="${id}">${esc(c.plan.stepsText)}</textarea>
    <div class="acts"><button class="link" data-a="cdel" data-id="${id}">删除</button><span class="sp"></span><button class="pri" data-a="go" data-id="${id}">开始执行</button></div>`;
  if (c.stage === 1) {
    const steps = c.steps.map((x, i) => `<li class="note"><input type="checkbox" data-a="sdone" data-id="${id}" data-i="${i}" ${x.done ? "checked" : ""}><span class="${x.done ? "done" : ""}">${esc(x.t)}</span></li>`).join("");
    const logs = c.logs.slice().reverse().map(l => `<div class="log"><small>${fmt(l.ts)}</small>${esc(l.t)}</div>`).join("");
    return `${c.plan.goal ? `<label>目标</label><div>${esc(c.plan.goal)}</div>` : ""}
      <label>步骤进度 ${nd}/${nt}</label><div class="bar"><div style="width:${nt ? nd / nt * 100 : 0}%"></div></div>
      <ul>${steps || `<div class="empty">没有步骤，可以回计划补充。</div>`}</ul>
      <label>记录进展</label><div class="row"><input type="text" id="log-${id}" placeholder="今天做了什么、遇到什么"><button data-a="ladd" data-id="${id}">记录</button></div>${logs}
      <div class="acts"><button data-a="back" data-id="${id}">回到计划</button><span class="sp"></span><button class="pri" data-a="go" data-id="${id}">进入复盘</button></div>`;
  }
  if (c.stage === 2) {
    const days = c.startTs ? Math.max(1, Math.round((Date.now() - c.startTs) / 864e5)) : 0;
    return `
    <div class="msg">完成 ${nd}/${nt} 个步骤（${nt ? Math.round(nd / nt * 100) : 0}%）${days ? "，本轮用时 " + days + " 天" : ""}${c.plan.metric ? "<br>成功标准：" + esc(c.plan.metric) : ""}</div>
    <label>做得好的（保持）</label><textarea rows="3" data-f="review.good" data-id="${id}">${esc(c.review.good)}</textarea>
    <label>问题与原因（改进）</label><textarea rows="3" data-f="review.bad" data-id="${id}">${esc(c.review.bad)}</textarea>
    <label>收获与教训</label><textarea rows="3" data-f="review.lesson" data-id="${id}">${esc(c.review.lesson)}</textarea>
    <label>完成度自评</label><select data-f="review.score" data-id="${id}">${[1, 2, 3, 4, 5].map(n => `<option value="${n}" ${String(c.review.score) === String(n) ? "selected" : ""}>${n} 分</option>`).join("")}</select>
    <div class="acts"><button data-a="back" data-id="${id}">回到执行</button><span class="sp"></span><button class="pri" data-a="go" data-id="${id}">进入迭代</button></div>`;
  }
  const left = c.steps.filter(s => !s.done).length;
  return `
    <label>复盘小结：${esc(c.review.lesson || "（未填写）")}</label>
    ${c.review.bad ? `<label>要改进：${esc(c.review.bad)}</label>` : ""}
    <label>下一轮的改进行动（每行一条，会成为下一轮的计划步骤）</label><textarea rows="4" data-f="next" data-id="${id}">${esc(c.next)}</textarea>
    <div class="note"><input type="checkbox" data-a="carry" data-id="${id}" ${c.carry ? "checked" : ""}><span>把本轮未完成的 ${left} 个步骤一并带入下一轮</span></div>
    <div class="acts"><button data-a="back" data-id="${id}">回到复盘</button><span class="sp"></span><button data-a="finish" data-id="${id}">结束这件事</button><button class="pri" data-a="next" data-id="${id}">开启第 ${c.round + 1} 轮</button></div>`;
}
function finHTML(c) {
  return `<label>最终目标</label><div>${esc(c.plan.goal || "未填写")}</div><div class="acts"><button class="link" data-a="cdel" data-id="${c.id}">删除</button><span class="sp"></span><button data-a="reopen" data-id="${c.id}">重新打开</button></div>`;
}
function histHTML(c) {
  if (!c.history.length) return "";
  return `<div class="hist"><b>往期轮次</b>${c.history.slice().reverse().map(h => `<div>第 ${h.round} 轮，${fmt(h.ts)}，完成 ${h.done}/${h.total}，自评 ${h.score} 分${h.lesson ? "<br>教训：" + esc(h.lesson) : ""}</div>`).join("")}</div>`;
}

/* 回顾 */
function allLessons() {
  const r = [];
  db.cycles.forEach(c => {
    c.history.forEach(h => h.lesson && r.push({ t: c.title, r: h.round, l: h.lesson, ts: h.ts }));
    if (c.stage >= 2 && c.review.lesson) r.push({ t: c.title, r: c.round, l: c.review.lesson, ts: Date.now() });
  });
  return r.sort((a, b) => b.ts - a.ts);
}
function lessonsHTML(q) {
  const L = allLessons().filter(x => !q || (x.t + x.l).toLowerCase().includes(q.toLowerCase()));
  return L.map(x => `<div class="les">${esc(x.l)}<small>${esc(x.t)} · 第 ${x.r} 轮</small></div>`).join("") || `<div class="empty">${q ? "没有匹配的经验。" : "复盘时写下的教训会汇总在这里。"}</div>`;
}
function recHTML() {
  const hs = [];
  db.cycles.forEach(c => c.history.forEach(h => hs.push(Object.assign({ t: c.title }, h))));
  hs.sort((a, b) => a.ts - b.ts);
  const avg = hs.length ? (hs.reduce((s, h) => s + Number(h.score), 0) / hs.length).toFixed(1) : "-";
  const rate = hs.length ? Math.round(hs.reduce((s, h) => s + (h.total ? h.done / h.total : 0), 0) / hs.length * 100) + "%" : "-";
  const bars = hs.slice(-12).map(h => `<i style="height:${Number(h.score) * 20}%" title="${esc(h.t)} 第${h.round}轮 ${h.score}分"></i>`).join("");
  return `<div class="kpi">
      <div><b>${db.cycles.length}</b><small>循环总数</small></div>
      <div><b>${hs.length}</b><small>已复盘轮次</small></div>
      <div><b>${avg}</b><small>平均自评</small></div>
      <div><b>${rate}</b><small>平均完成率</small></div></div>
    ${hs.length ? sec("近 12 轮自评走势", `<div class="trend">${bars}</div>`) : ""}
    ${sec("经验库", `<input type="text" id="q" placeholder="搜索教训或事项名称"><div id="les">${lessonsHTML("")}</div>`)}
    ${sec("备份", `<div class="acts" style="margin-top:0"><button data-a="export">导出数据</button><button data-a="import">导入数据</button><input type="file" id="imp" accept=".json" hidden></div>`)}`;
}

/* ---------- 操作 ---------- */
const newCycle = t => ({ id: Date.now(), title: t, round: 1, stage: 0, archived: false, pri: "中", tag: "", carry: true, startTs: Date.now(),
  plan: { goal: "", metric: "", due: "", stepsText: "" }, steps: [], logs: [],
  review: { good: "", bad: "", lesson: "", score: "3" }, next: "", history: [] });

function go(c) {
  if (c.stage === 0) {
    const ls = lines(c.plan.stepsText);
    if (!c.plan.goal.trim() && !ls.length) return alert("先写下目标或至少一个步骤");
    const old = new Map(c.steps.map(s => [s.t, s.done]));
    c.steps = ls.map(t => ({ t, done: old.get(t) || false }));
  }
  c.stage++;
}
function nextRound(c) {
  const d = c.steps.filter(s => s.done).length;
  c.history.push({ round: c.round, ts: Date.now(), done: d, total: c.steps.length, score: c.review.score, lesson: c.review.lesson, goal: c.plan.goal });
  const left = c.carry ? c.steps.filter(s => !s.done).map(s => s.t) : [];
  c.round++; c.stage = 0; c.startTs = Date.now();
  c.plan.stepsText = lines(c.next).concat(left).join("\n"); c.steps = []; c.logs = [];
  c.review = { good: "", bad: "", lesson: "", score: "3" }; c.next = "";
}

function memoAct(a, id, i, v) {
  const c = getC(id);
  switch (a) {
    case "tab": tab = v; return render();
    case "flt": flt = v; return render();
    case "nadd": { const t = $("#ntext").value.trim(); if (!t) return; db.notes.unshift({ id: Date.now(), t, done: false }); break; }
    case "ntoggle": { const n = db.notes.find(x => x.id === Number(id)); n.done = !n.done; break; }
    case "nedit": { const n = db.notes.find(x => x.id === Number(id)); const t = prompt("修改：", n.t); if (!t) return; n.t = t.trim(); break; }
    case "ndel": db.notes = db.notes.filter(x => x.id !== Number(id)); break;
    case "n2c": { const n = db.notes.find(x => x.id === Number(id)); const c2 = newCycle(n.t); db.cycles.unshift(c2); db.notes = db.notes.filter(x => x !== n); openId = c2.id; tab = "jzfd"; flt = "act"; break; }
    case "cadd": {
      const t = $("#ctitle").value.trim(); if (!t) return;
      const tp = TPL[$("#ctpl").value] || {}, c2 = newCycle(t);
      c2.plan.goal = tp.goal || ""; c2.plan.metric = tp.metric || ""; c2.plan.stepsText = tp.steps || "";
      db.cycles.unshift(c2); openId = c2.id; flt = "act"; break;
    }
    case "copen": openId = openId === Number(id) ? null : Number(id); return render();
    case "open2": openId = Number(id); tab = "jzfd"; flt = "act"; return render();
    case "cdel": if (!confirm("确定删除这件事及其全部记录？")) return; db.cycles = db.cycles.filter(x => x.id !== Number(id)); openId = null; break;
    case "go": go(c); break;
    case "back": c.stage--; break;
    case "sdone": {
      const s = c.steps[Number(i)]; s.done = !s.done;
      if (s.done) db.dlog.push(Date.now()); else db.dlog.pop();
      db.dlog = db.dlog.slice(-500); break;
    }
    case "ladd": { const t = $("#log-" + id).value.trim(); if (!t) return; c.logs.push({ ts: Date.now(), t }); break; }
    case "carry": c.carry = !c.carry; break;
    case "next": nextRound(c); break;
    case "finish": c.archived = true; break;
    case "reopen": c.archived = false; break;
    case "export": {
      const el = document.createElement("a");
      el.href = URL.createObjectURL(new Blob([JSON.stringify(db, null, 1)], { type: "application/json" }));
      el.download = "memo-backup-" + new Date().toISOString().slice(0, 10) + ".json"; el.click(); return;
    }
    case "import": return $("#imp").click();
  }
  touch(); render();
}

document.addEventListener("input", e => {
  if (e.target.id === "q") { $("#les").innerHTML = lessonsHTML(e.target.value.trim()); return; }
  const f = e.target.dataset && e.target.dataset.f;
  if (!f) return;
  const c = getC(e.target.dataset.id); if (!c) return;
  const p = f.split("."); let o = c;
  while (p.length > 1) o = o[p.shift()];
  o[p[0]] = e.target.value;
  touch();
});
document.addEventListener("change", async e => {
  if (e.target.id !== "imp" || !e.target.files[0]) return;
  try {
    const d = JSON.parse(await e.target.files[0].text());
    if (!Array.isArray(d) && !Array.isArray(d.notes) && !Array.isArray(d.cycles)) throw 0;
    if (!confirm("导入会覆盖当前全部数据，确定继续？")) return;
    db = norm(d); touch(); render();
  } catch { alert("文件格式不对，请选择之前导出的 JSON 备份"); }
});
