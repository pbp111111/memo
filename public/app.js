/* 公用：登录、账号安全 */
let tok = "", user = "", mode = "login", me = null;
const $ = s => document.querySelector(s);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmt = ts => new Date(ts).toLocaleString("zh-CN", { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
const AH = () => ({ Authorization: "Bearer " + tok });
async function post(path, o) {
  const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(o) });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || "请求失败");
  return d;
}
function clearAuth() { try { localStorage.removeItem("memo_tok"); localStorage.removeItem("memo_user"); localStorage.removeItem("memo_key"); } catch {} }
const sec = (t, b) => `<h3>${t}</h3>${b}`;

/* ---------- 登录与加载 ---------- */
async function loadData() {
  const m = await fetch("/api/me", { headers: AH() });
  if (m.status === 401) { clearAuth(); return false; }
  if (!m.ok) throw new Error("加载失败");
  showMe(await m.json());
  db = norm(); ver = 0;
  if (me.perm.memo) { const d = await fetchNotes(); db = d.data; ver = d.v; }
  base = copy(db);
  $("#who").textContent = user;
  $("#login").hidden = true; $("#app").hidden = false; render(); route();
  return true;
}
function showMe(d) {
  me = d;
  $("#nomail").hidden = !!me.email;
  $("#mcur").textContent = me.email ? "当前绑定：" + me.email : "尚未绑定邮箱";
  $("#i-memo").hidden = !me.perm.memo;
  $("#i-music").hidden = !me.perm.music;
  $("#i-admin").hidden = !me.admin;
  $('[data-m="add"]').hidden = !me.perm.upload;
}
async function authed(path, o) {
  const r = await fetch(path, { method: "POST", headers: Object.assign({ "Content-Type": "application/json" }, AH()), body: JSON.stringify(o) });
  const d = await r.json().catch(() => ({}));
  if (r.status === 401) { clearAuth(); alert("登录已过期，请重新登录"); location.reload(); throw new Error("expired"); }
  if (!r.ok) throw new Error(d.error || "请求失败");
  return d;
}
function saveTok(t) { tok = t; try { localStorage.setItem("memo_tok", t); } catch {} }
async function loadMe() {
  const r = await fetch("/api/me", { headers: AH() });
  if (r.ok) showMe(await r.json());
}
function cooldown(btn, sec) {
  btn.disabled = true; const t0 = btn.dataset.t || btn.textContent; btn.dataset.t = t0;
  const iv = setInterval(() => { if (--sec <= 0) { clearInterval(iv); btn.disabled = false; btn.textContent = t0; } else btn.textContent = sec + " 秒后重发"; }, 1000);
  btn.textContent = sec + " 秒后重发";
}
function setMode(m) {
  mode = m;
  const reg = m === "reg", rst = m === "reset";
  $("#f-usr").hidden = rst; $("#f-mail").hidden = m === "login"; $("#f-code").hidden = m === "login"; $("#legbox").hidden = !reg;
  $("#plbl").textContent = rst ? "新密码" : "密码";
  $("#pwd").autocomplete = m === "login" ? "current-password" : "new-password";
  $("#lbtn").textContent = reg ? "提交注册申请" : rst ? "重置密码" : "登录";
  $("#mbtn").textContent = m === "login" ? "没有账号？注册" : "已有账号？登录";
  $("#fbtn").hidden = m !== "login";
  $("#lhint").textContent = rst ? "输入注册邮箱，收到验证码后设置新密码。" : reg ? "注册需要验证邮箱，并经管理员同意后才能登录。" : "登录后，数据跟着账号走，换设备也能同步。";
}
async function auth() {
  const u = $("#usr").value.trim(), p = $("#pwd").value, email = $("#mail").value.trim(), code = $("#code").value.trim();
  try {
    if (mode === "reset") {
      if (!email || !code || !p) return alert("请填写邮箱、验证码和新密码");
      if (p.length < 6) return alert("新密码至少 6 位");
      await post("/api/reset", { email, code, nw: p });
      alert("密码已重置，请用新密码登录");
      $("#pwd").value = ""; $("#code").value = ""; setMode("login"); return;
    }
    if (!u || !p) return alert("请填写账号和密码");
    if (mode === "reg" && (!email || !code)) return alert("请填写邮箱，并输入收到的验证码");
    const d = await post(mode === "reg" ? "/api/register" : "/api/login", mode === "reg" ? { u, p, email, code, legacy: $("#leg").value.trim() } : { u, p });
    if (d.pending) {
      $("#pwd").value = ""; $("#code").value = ""; $("#leg").value = ""; setMode("login");
      return alert("申请已提交。管理员同意后，你就可以用这个账号登录了。");
    }
    tok = d.token; user = d.u;
    try { localStorage.setItem("memo_tok", tok); localStorage.setItem("memo_user", user); localStorage.removeItem("memo_key"); } catch {}
    $("#pwd").value = ""; $("#code").value = "";
    await loadData();
  } catch (e) { alert(e.message); }
}
async function sendCode() {
  const email = $("#mail").value.trim();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) return alert("请先填写正确的邮箱");
  const btn = $("#cbtn");
  try {
    await post("/api/code", { email, purpose: mode === "reset" ? "reset" : "register" });
    cooldown(btn, 60);
    alert(mode === "reset" ? "如果该邮箱已注册，验证码已发送，请查收（注意垃圾邮件箱）。" : "验证码已发送，请查收邮件（注意垃圾邮件箱）。");
  } catch (e) { alert(e.message); }
}
async function doPw() {
  const old = $("#op").value, nw = $("#np").value;
  if (!old || !nw) return alert("请填写当前密码和新密码");
  if (nw.length < 6) return alert("新密码至少 6 位");
  try {
    await flush();
    const d = await authed("/api/passwd", { old, nw });
    saveTok(d.token); $("#op").value = ""; $("#np").value = "";
    alert("密码已修改，其他设备已退出登录");
  } catch (e) { if (e.message !== "expired") alert(e.message); }
}
async function sendBind() {
  const email = $("#nm").value.trim();
  if (!email) return alert("请填写新邮箱");
  try { await authed("/api/email/code", { email }); cooldown($("#nbtn"), 60); alert("验证码已发送到新邮箱，请查收。"); }
  catch (e) { if (e.message !== "expired") alert(e.message); }
}
async function doUnbind() {
  if (!me || !me.email) return alert("当前没有绑定邮箱");
  const p = $("#mp").value;
  if (!p) return alert("请在下方“当前密码”框里填写密码后再解绑");
  if (!confirm("解绑后，忘记密码时将无法通过邮箱找回账号。确定解绑？")) return;
  try {
    await authed("/api/email/unbind", { p });
    $("#mp").value = "";
    await loadMe(); alert("邮箱已解绑");
  } catch (e) { if (e.message !== "expired") alert(e.message); }
}
async function doBind() {
  const email = $("#nm").value.trim(), code = $("#nc").value.trim(), p = $("#mp").value;
  if (!email || !code || !p) return alert("请填写新邮箱、验证码和当前密码");
  try {
    await authed("/api/email/bind", { email, code, p });
    $("#nm").value = ""; $("#nc").value = ""; $("#mp").value = "";
    await loadMe(); alert("邮箱已绑定");
  } catch (e) { if (e.message !== "expired") alert(e.message); }
}
function act(a, id, i, v) {
  switch (a) {
    case "login": return auth();
    case "regmode": return setMode(mode === "login" ? "reg" : "login");
    case "resetmode": return setMode("reset");
    case "sendcode": return void sendCode();
    case "passwd": loadMe().catch(() => {}); return $("#dlg").showModal();
    case "dopw": return void doPw();
    case "sendbind": return void sendBind();
    case "dobind": return void doBind();
    case "dounbind": return void doUnbind();
    case "closedlg": return $("#dlg").close();
    case "logout": flush().finally(() => { fetch("/api/logout", { method: "POST", headers: AH() }).finally(() => { clearAuth(); location.reload(); }); }); return;
    default: return memoAct(a, id, i, v);
  }
}
