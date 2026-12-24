/* ---------- 音乐（歌曲存在云端） ---------- */
const au = $("#au");
let songs = [], curId = null, loop = "list", mkey = "", idb, busy = false;
const openDB = () => idb || (idb = new Promise((ok, no) => {
  const r = indexedDB.open("music-" + user, 1);
  r.onupgradeneeded = () => r.result.createObjectStore("songs", { keyPath: "id", autoIncrement: true });
  r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error);
}));
async function store(mode, fn) {
  const d = await openDB();
  return new Promise((ok, no) => {
    const t = d.transaction("songs", mode), r = fn(t.objectStore("songs"));
    t.oncomplete = () => ok(r && r.result); t.onerror = t.onabort = () => no(t.error);
  });
}
const localSongs = () => store("readonly", x => x.getAll()).catch(() => []);
async function loadSongs() {
  const r = await fetch("/api/songs", { headers: AH() });
  if (!r.ok) throw new Error();
  const d = await r.json(); mkey = d.k; songs = d.songs; drawSongs(); showLocal();
}
async function showLocal() { const n = (await localSongs()).length; $("#localbox").hidden = !n || !me.perm.upload; $("#localn").textContent = n; }
async function upload(name, blob) {
  if (blob.size > 25 * 1024 * 1024) throw new Error("超过 25MB");
  const r = await fetch("/api/songs?name=" + encodeURIComponent(name), { method: "POST", headers: Object.assign({ "Content-Type": blob.type || "audio/mpeg" }, AH()), body: blob });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || "上传失败");
  songs.push(d); drawSongs();
}
async function uploadAll(list) {
  if (busy) return;
  busy = true; const bad = [];
  for (let i = 0; i < list.length; i++) {
    const x = list[i];
    $("#upstat").textContent = `正在上传 ${i + 1}/${list.length}：${x.name}`;
    try { await upload(x.name, x.blob); if (x.local) await store("readwrite", t => t.delete(x.local)); }
    catch (e) { bad.push(x.name + "（" + e.message + "）"); }
  }
  busy = false; $("#upstat").textContent = bad.length ? "未上传：" + bad.join("、") : "上传完成"; showLocal();
}
function drawSongs() {
  $("#songs").innerHTML = songs.map(x => `<li class="note song ${x.id === curId ? "on" : ""}" data-m="play" data-id="${x.id}"><span>${esc(x.name)}</span><button class="link" data-m="del" data-id="${x.id}">删</button></li>`).join("") || `<li class="empty">还没有歌曲。点“添加歌曲”，从手机或电脑里选音频文件。</li>`;
}
function play(id) {
  const x = songs.find(s => s.id === id); if (!x) return;
  curId = id;
  au.src = "/api/songs/" + id + "?k=" + mkey; au.play().catch(() => {});
  $("#pname").textContent = x.name;
  if ("mediaSession" in navigator) navigator.mediaSession.metadata = new MediaMetadata({ title: x.name });
  drawSongs();
}
function step(n) {
  if (!songs.length) return;
  if (loop === "rand" && songs.length > 1) { const o = songs.filter(s => s.id !== curId); return play(o[Math.floor(Math.random() * o.length)].id); }
  const i = songs.findIndex(s => s.id === curId);
  play(songs[i < 0 ? 0 : (i + n + songs.length) % songs.length].id);
}
const toggle = () => curId === null ? step(1) : au.paused ? au.play() : au.pause();
const mmss = t => isFinite(t) ? Math.floor(t / 60) + ":" + String(Math.floor(t % 60)).padStart(2, "0") : "0:00";
au.onplay = () => $("#pbtn").textContent = "暂停";
au.onpause = () => $("#pbtn").textContent = "播放";
au.onended = () => loop === "one" ? au.play() : step(1);
au.onerror = () => { if (curId !== null) $("#pname").textContent = "无法播放。请返回桌面再进入重试，或换成 MP3、M4A"; };
au.ontimeupdate = () => { $("#seek").value = au.duration ? au.currentTime / au.duration * 1000 : 0; $("#ptime").textContent = mmss(au.currentTime) + " / " + mmss(au.duration); };
$("#seek").oninput = e => { if (au.duration) au.currentTime = e.target.value / 1000 * au.duration; };
if ("mediaSession" in navigator) {
  navigator.mediaSession.setActionHandler("previoustrack", () => step(-1));
  navigator.mediaSession.setActionHandler("nexttrack", () => step(1));
}
$("#files").onchange = async e => {
  const fs = [...e.target.files].map(f => ({ name: f.name.replace(/\.[^.]+$/, ""), blob: f }));
  e.target.value = ""; await uploadAll(fs);
};
$("#music").addEventListener("click", async e => {
  const b = e.target.closest("[data-m]"); if (!b) return;
  const m = b.dataset.m, id = b.dataset.id;
  if (m === "add") $("#files").click();
  else if (m === "play") play(id);
  else if (m === "sync") await uploadAll((await localSongs()).map(x => ({ name: x.name, blob: x.blob, local: x.id })));
  else if (m === "toggle") toggle();
  else if (m === "prev") step(-1);
  else if (m === "next") step(1);
  else if (m === "mode") { loop = { list: "one", one: "rand", rand: "list" }[loop]; b.textContent = { list: "列表循环", one: "单曲循环", rand: "随机播放" }[loop]; }
  else if (m === "del" && confirm("从云端删除这首歌？所有设备都会删除。")) {
    const r = await fetch("/api/songs/" + id, { method: "DELETE", headers: AH() });
    if (!r.ok) return alert("删除失败，请重试");
    if (id === curId) { au.pause(); au.removeAttribute("src"); curId = null; $("#pname").textContent = "未在播放"; }
    songs = songs.filter(x => x.id !== id); drawSongs();
  }
});
