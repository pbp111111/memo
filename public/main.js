/* 启动、桌面、全局点击和回车 */
/* ---------- 桌面 ---------- */
function route() {
  const h = location.hash.slice(1);
  const can = me && { memo: me.perm.memo, music: me.perm.music, students: true, admin: me.admin };
  const cur = can && can[h] ? h : "home";
  ["home", "memo", "music", "students", "admin"].forEach(k => $("#" + k).hidden = k !== cur);
  if (cur === "music") loadSongs().catch(() => alert("歌曲列表加载失败，请检查网络后重试"));
  if (cur === "students") $("#sframe").contentWindow.location.replace("/students");
  if (cur === "admin") loadUsers();
  scrollTo(0, 0);
}
addEventListener("hashchange", route);
function tick() {
  const d = new Date();
  $("#clock").textContent = d.toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit", hour12: false });
  $("#date").textContent = d.toLocaleDateString("zh-CN", { month: "long", day: "numeric", weekday: "long" });
}
tick(); setInterval(tick, 10000);

document.addEventListener("click", e => {
  const b = e.target.closest("[data-a]");
  if (!b || b.tagName === "INPUT" && b.type !== "checkbox") return;
  act(b.dataset.a, b.dataset.id, b.dataset.i, b.dataset.v);
});
document.addEventListener("keydown", e => {
  if (e.key !== "Enter" || e.isComposing) return;
  const id = e.target.id || "";
  if (id === "usr" || id === "pwd" || id === "leg" || id === "mail" || id === "code") act("login");
  else if (id === "ntext") act("nadd");
  else if (id === "ctitle") act("cadd");
  else if (id.startsWith("log-")) act("ladd", id.slice(4));
});

(async () => {
  try { tok = localStorage.getItem("memo_tok") || ""; user = localStorage.getItem("memo_user") || ""; } catch {}
  if (tok) { try { await loadData(); } catch { setTimeout(() => location.reload(), 3000); } }
})();

if ("serviceWorker" in navigator) navigator.serviceWorker.register("/sw.js");

