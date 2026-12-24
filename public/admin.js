/* ---------- 账号管理（仅管理员，权限由服务器校验） ---------- */
const STN = { pending: "待审批", active: "正常", disabled: "已停用" };
let users = [];
async function loadUsers() {
  $("#alist").innerHTML = `<div class="empty">加载中…</div>`;
  try {
    const r = await fetch("/api/admin/users", { headers: AH() });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || "加载失败");
    users = d.users; drawUsers();
  } catch (e) { $("#alist").innerHTML = `<div class="empty">${esc(e.message)}。点“刷新”重试。</div>`; }
}
function userHTML(x) {
  const info = `<b>${esc(x.u)}</b> <span class="tag ${x.st === "disabled" ? "late" : ""}">${x.admin ? "管理员" : STN[x.st]}</span>
    <div class="rd">${x.email ? esc(x.email) : "未绑定邮箱"}${x.at ? "，申请于 " + fmt(x.at) : ""}，歌曲占用 ${(x.used / 1048576).toFixed(1)}MB</div>`;
  if (x.admin) return `<div class="usr">${info}</div>`;
  const ck = (k, n) => `<label><input type="checkbox" data-p="${k}" ${x.perm[k] ? "checked" : ""}> ${n}</label>`;
  const btn = (a, n, cls = "") => `<button data-ad="${a}" class="${cls}">${n}</button>`;
  const acts = x.st === "pending"
    ? btn("reject", "拒绝", "danger") + `<span class="sp"></span>` + btn("approve", "同意注册", "pri")
    : btn("delete", "删除", "link danger") + `<span class="sp"></span>` +
      (x.st === "active" ? btn("kick", "强制下线") + btn("disable", "停用") : btn("enable", "启用")) + btn("perm", "保存权限", "pri");
  return `<div class="usr" data-u="${esc(x.u)}">${info}
    <div class="ck">${ck("memo", "备忘录")}${ck("music", "音乐")}${ck("upload", "上传歌曲")}<label>空间 <input type="number" data-p="quota" min="0" max="10240" value="${Number(x.perm.quota)}"> MB</label></div>
    <div class="acts">${acts}</div></div>`;
}
function drawUsers() {
  const group = st => users.filter(x => x.st === st).sort((a, b) => a.u.localeCompare(b.u, "zh"));
  const wait = group("pending");
  $("#alist").innerHTML = sec(`待审批（${wait.length}）`, wait.map(userHTML).join("") || `<div class="empty">没有等待审批的申请。</div>`)
    + ["active", "disabled"].map(st => { const L = group(st); return L.length ? sec(`${STN[st]}（${L.length}）`, L.map(userHTML).join("")) : ""; }).join("");
}
const ASK = {
  reject: u => `拒绝 ${u} 的注册申请？`,
  disable: u => `停用 ${u}？对方会立即退出登录，数据保留。`,
  delete: u => `删除 ${u}？账号、备忘和歌曲都会永久删除，无法恢复。`
};
$("#admin").addEventListener("click", async e => {
  const b = e.target.closest("[data-ad]"); if (!b) return;
  const a = b.dataset.ad;
  if (a === "reload") return loadUsers();
  const card = b.closest("[data-u]"), u = card.dataset.u;
  if (ASK[a] && !confirm(ASK[a](u))) return;
  const val = k => card.querySelector(`[data-p="${k}"]`);
  const perm = { memo: val("memo").checked, music: val("music").checked, upload: val("upload").checked, quota: Number(val("quota").value) };
  b.disabled = true;
  try {
    await authed("/api/admin/user", { u, action: a, perm });
    // 直接改本地列表：KV 同步有延迟，马上重新读取可能还是旧数据
    const x = users.find(y => y.u === u);
    if (a === "reject" || a === "delete") users = users.filter(y => y !== x);
    else if (a === "approve" || a === "perm") { x.perm = perm; if (a === "approve") x.st = "active"; }
    else if (a === "disable") x.st = "disabled";
    else if (a === "enable") x.st = "active";
    drawUsers();
    if (a === "perm") alert("权限已保存");
    if (a === "kick") alert("已让该账号的所有设备退出登录");
  } catch (err) { b.disabled = false; if (err.message !== "expired") alert(err.message); }
});

