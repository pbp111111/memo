/*
 * 部署前需要配置（Workers → Settings → Variables and Secrets）：
 *   KV 绑定：NOTES（原来就有）
 *   Secret：RESEND_API_KEY   —— Resend 的 API Key（https://resend.com）
 *   变量：  MAIL_FROM        —— 发件人，如 "备忘录 <noreply@你的域名>"（域名需在 Resend 验证）
 * 没配置这两项时，发验证码会返回“邮件服务未配置”，注册和找回密码将不可用。
 *   Secret：ADMIN_EMAIL   —— 管理员邮箱。绑定了这个邮箱（经验证码确认）的账号就是管理员
 *   D1 绑定：DB（推荐）   —— 让“同时编辑防护”严格生效；不绑定时用 KV 做尽力检查
 *                            不配置的话没有人能审批，新注册会一直停在“待审批”
 *   定时任务（Settings → Triggers → Cron Triggers）：0 0 * * *  —— 北京时间每天 8:00 发待办邮件
 */
const enc = new TextEncoder();
const ITER = 50000; // 如果日志出现 CPU 超限（错误 1102），可调低；已注册账号会按各自记录的次数验证
const CODE_TTL = 600;      // 验证码有效期（秒）
const CODE_TRIES = 5;      // 同一验证码最多试错次数
const MAX_FAILS = 5;       // 密码连续错误上限（15 分钟内）
const PW_MAX = 128;

const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
const unhex = s => new Uint8Array(s.match(/../g).map(h => parseInt(h, 16)));
const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
const err = (m, s = 400) => J({ error: m }, s);
const same = (a, b) => { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; };
const nameOf = u => String(u || "").trim().toLowerCase();
const mailOf = e => String(e || "").trim().toLowerCase();
const emailOk = e => e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e);
const mask = e => { const [a, b] = e.split("@"); return a.slice(0, 2) + "***@" + b; };
const pwOk = p => typeof p === "string" && p.length >= 6 && p.length <= PW_MAX;

/* ---------- 密码 ---------- */
async function hash(p, salt, iterations) {
  const k = await crypto.subtle.importKey("raw", enc.encode(p), "PBKDF2", false, ["deriveBits"]);
  return hex(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, k, 256));
}
async function sha(s) { return hex(await crypto.subtle.digest("SHA-256", enc.encode(s))); }

const getUser = async (env, name) => JSON.parse((await env.NOTES.get("user:" + name)) || "null");
const putUser = (env, name, rec) => env.NOTES.put("user:" + name, JSON.stringify(rec));

// 生成新的密码字段，保留邮箱等其他字段；sv 加 1 让所有旧登录失效
async function withPassword(rec, p) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return Object.assign({}, rec, { s: hex(salt), i: ITER, h: await hash(p, salt, ITER), sv: (rec && rec.sv || 0) + 1 });
}
async function pwMatch(rec, p) {
  if (!rec) { await hash("x", new Uint8Array(16), ITER); return false; } // 账号不存在时也花同样的时间
  return same(await hash(String(p || "").slice(0, PW_MAX), unhex(rec.s), rec.i || ITER), rec.h);
}
// 带失败计数的密码校验：返回 "ok" | "bad" | "locked"
async function guardedCheck(env, name, rec, p) {
  const fk = "fail:" + name;
  const fails = Number((await env.NOTES.get(fk)) || 0);
  if (fails >= MAX_FAILS) return "locked";
  if (!(await pwMatch(rec, p))) { await env.NOTES.put(fk, String(fails + 1), { expirationTtl: 900 }); return "bad"; }
  await env.NOTES.delete(fk);
  return "ok";
}

/* ---------- 带版本号的文档（备忘录、学生资料） ---------- */
let ready;
const table = env => ready || (ready = env.DB.prepare("CREATE TABLE IF NOT EXISTS docs (k TEXT PRIMARY KEY, v INTEGER NOT NULL, body TEXT NOT NULL)").run().catch(e => { ready = null; throw e; }));
async function readDoc(env, k) {
  if (env.DB) {
    await table(env);
    const row = await env.DB.prepare("SELECT v, body FROM docs WHERE k = ?").bind(k).first();
    if (row) return row;
    return { v: 0, body: await env.NOTES.get(k) }; // 老数据仍在 KV，第一次保存时转入 D1
  }
  const r = await env.NOTES.getWithMetadata(k);
  return { v: (r.metadata && r.metadata.v) || 0, body: r.value };
}
// base 是客户端读到的版本号；期间别人保存过就返回 null
async function writeDoc(env, k, body, base) {
  if (env.DB) {
    await table(env);
    const q = base === 0
      ? env.DB.prepare("INSERT INTO docs (k, v, body) VALUES (?, 1, ?) ON CONFLICT(k) DO NOTHING").bind(k, body)
      : env.DB.prepare("UPDATE docs SET v = v + 1, body = ? WHERE k = ? AND v = ?").bind(body, k, base);
    return (await q.run()).meta.changes ? base + 1 : null;
  }
  if ((await readDoc(env, k)).v !== base) return null;
  await env.NOTES.put(k, body, { metadata: { v: base + 1 } });
  return base + 1;
}
async function saveDoc(req, env, k, isValid) {
  const t = await req.text(), h = req.headers.get("X-Base-Version");
  if (enc.encode(t).length > 1900000) return err("数据太大", 413);
  let d; try { d = JSON.parse(t); } catch {}
  if (!d || !isValid(d)) return err("参数错误");
  if (!/^\d+$/.test(h || "")) return err("页面版本过旧，请刷新后再试", 409);
  const v = await writeDoc(env, k, t, Number(h));
  return v === null ? err("数据已在别处更新", 409) : J({ ok: true, v });
}

/* ---------- 共享学生名单 ---------- */
const SHARED = "crm:shared";
async function readStudents(env, user, admin) {
  let d = await readDoc(env, SHARED);
  if (!d.body && admin) { // 首次使用：把管理员的名单转为共享，原名单保留不动
    const own = JSON.parse((await readDoc(env, "crm:" + user)).body || "[]");
    await writeDoc(env, SHARED, JSON.stringify(own.map(x => ({ ...x, owner: user }))), 0);
    d = await readDoc(env, SHARED);
  }
  return d;
}
// 老师只能改自己的学生：服务器把他交来的名单合并进共享名单
async function saveStudents(req, env, user, admin) {
  const t = await req.text(), h = req.headers.get("X-Base-Version");
  let d; try { d = JSON.parse(t); } catch {}
  if (!Array.isArray(d) || !d.every(x => x && Number.isFinite(x.id))) return err("参数错误");
  const cur = await readDoc(env, SHARED);
  if (!/^\d+$/.test(h || "") || !cur.body || Number(h) !== cur.v) return err("数据已在别处更新", 409);
  const old = JSON.parse(cur.body), byId = new Map(old.map(x => [x.id, x])), ids = new Set(d.map(x => x.id));
  if (ids.size !== d.length) return err("参数错误");
  let list;
  if (admin) list = d.map(x => ({ ...x, owner: typeof x.owner === "string" ? x.owner : byId.get(x.id)?.owner || "" }));
  else {
    if (old.some(x => x.owner === user && !ids.has(x.id))) return err("只有管理员可以删除学生", 403);
    if (d.some(x => byId.has(x.id) && byId.get(x.id).owner !== user)) return err("不能修改别人的学生", 403);
    list = old.filter(x => x.owner !== user).concat(d.map(x => ({ ...x, owner: user })));
  }
  // 跟进人：已有记录以服务器原值为准；老师新增的记录一律记为本人
  const key = l => l.ts + "|" + l.t;
  for (const x of list) {
    const had = new Map((byId.get(x.id)?.logs || []).map(l => [key(l), l.by]));
    for (const l of x.logs || []) {
      if (had.has(key(l))) l.by = had.get(key(l));
      else if (!admin) l.by = user;
    }
  }
  const body = JSON.stringify(list);
  if (enc.encode(body).length > 1900000) return err("数据太大", 413);
  const v = await writeDoc(env, SHARED, body, cur.v);
  return v === null ? err("数据已在别处更新", 409) : J({ ok: true, v });
}
/* ---------- 分表存储（阶段 8，需要 D1 绑定 DB） ---------- */
// 学生、跟进、缴费、上课各一张表；版本号放在 docs 表的 crm:v2 行
const VKEY = "crm:v2";
const SUB = ["logs", "pays", "uses"];
const VER = "(SELECT v FROM docs WHERE k = '" + VKEY + "')";
let splitReady;
const splitTables = env => splitReady || (splitReady = table(env).then(() => env.DB.batch(
  [env.DB.prepare("CREATE TABLE IF NOT EXISTS crm_students (id INTEGER PRIMARY KEY, owner TEXT NOT NULL, init INTEGER, body TEXT NOT NULL)")]
    .concat(SUB.map(t => env.DB.prepare(`CREATE TABLE IF NOT EXISTS crm_${t} (sid INTEGER NOT NULL, n INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY (sid, n))`)))
)).catch(e => { splitReady = null; throw e; }));
const marker = env => env.DB.prepare("SELECT v, body FROM docs WHERE k = ?").bind(VKEY).first();

// D1 单个参数上限约 2MB，按大小分批写入
function chunks(rows) {
  const out = [];
  let cur = [], size = 0;
  for (const r of rows) {
    const s = JSON.stringify(r);
    if (cur.length && size + s.length > 500000) { out.push("[" + cur.join(",") + "]"); cur = []; size = 0; }
    cur.push(s); size += s.length;
  }
  if (cur.length) out.push("[" + cur.join(",") + "]");
  return out;
}
// cond：附加条件，版本号不符时整批不写入
function inserts(env, list, cond, args) {
  const rows = { students: [], logs: [], pays: [], uses: [] };
  for (const x of list) {
    const { logs, book, ...rest } = x;
    rows.students.push([x.id, x.owner || "", book ? Math.floor(Number(book.init)) || 0 : null, JSON.stringify(rest)]);
    const part = { logs, pays: book?.pays, uses: book?.uses };
    for (const t of SUB) (part[t] || []).forEach((r, n) => rows[t].push([x.id, n, JSON.stringify(r)]));
  }
  return Object.entries(rows).flatMap(([t, r]) => {
    const cols = t === "students" ? 4 : 3;
    const pick = Array.from({ length: cols }, (_, i) => `json_extract(value, '$[${i}]')`).join(", ");
    return chunks(r).map(c => env.DB.prepare(`INSERT INTO crm_${t} SELECT ${pick} FROM json_each(?) WHERE ${cond}`).bind(c, ...args));
  });
}
// 人数、剩余课时、缴费总额（分），用于迁移核对
function totals(list) {
  let left = 0, paid = 0;
  for (const x of list) {
    left += Number(x.left) || 0;
    for (const p of x.book?.pays || []) if (!p.undo) paid += Math.round((Number(p.amount) || 0) * 100);
  }
  return { students: list.length, left, paid: paid / 100 };
}
// 返回版本标记；旧数据还在时先备份再迁移
async function ensureSplit(env, user, admin) {
  await splitTables(env);
  let m = await marker(env);
  if (m) return m;
  const d = await readStudents(env, user, admin);
  if (!d.body) return null;
  const list = JSON.parse(d.body);
  // 迁移前备份：D1 和 KV 各存一份，之后不再改动
  await env.DB.prepare("INSERT OR IGNORE INTO docs (k, v, body) VALUES ('crm:backup-v1', ?, ?)").bind(d.v, d.body).run();
  await env.NOTES.put("crm:backup-v1", d.body);
  try { // batch 是一个事务：任何一步失败都不会留下半套数据
    await env.DB.batch([
      env.DB.prepare("INSERT INTO docs (k, v, body) VALUES (?, ?, ?)").bind(VKEY, d.v + 1, JSON.stringify(totals(list))),
      ...["students"].concat(SUB).map(t => env.DB.prepare("DELETE FROM crm_" + t)),
      ...inserts(env, list, "1", [])
    ]);
  } catch (e) { if (!(await marker(env))) throw e; } // 另一个请求已经迁移完
  return marker(env);
}
// 直接拼接 JSON 文本，避免 5000 人时反复解析占用 CPU
async function readSplit(env, owner) {
  const mine = col => owner === null ? "" : ` WHERE ${col} IN (SELECT id FROM crm_students WHERE owner = ?)`;
  const bind = q => owner === null ? env.DB.prepare(q) : env.DB.prepare(q).bind(owner);
  const res = await env.DB.batch([
    bind("SELECT id, init, body FROM crm_students" + mine("id")),
    ...SUB.map(t => bind(`SELECT sid, body FROM crm_${t}${mine("sid")} ORDER BY sid, n`))
  ]);
  const [logs, pays, uses] = res.slice(1).map(r => {
    const m = new Map();
    for (const x of r.results) { const a = m.get(x.sid); if (a) a.push(x.body); else m.set(x.sid, [x.body]); }
    return id => "[" + (m.get(id) || []).join(",") + "]";
  });
  return "[" + res[0].results.map(s => s.body.slice(0, -1) + `,"logs":${logs(s.id)}` +
    (s.init === null ? "" : `,"book":{"init":${s.init},"pays":${pays(s.id)},"uses":${uses(s.id)}}`) + "}").join(",") + "]";
}
// 只接收改动过的学生：{ put: [学生], del: [id] }
async function patchStudents(req, env, user, admin) {
  const h = req.headers.get("X-Base-Version");
  const d = await req.json().catch(() => null);
  if (!d || !Array.isArray(d.put) || !Array.isArray(d.del) || !d.put.every(x => x && Number.isFinite(x.id)) || !d.del.every(Number.isFinite)) return err("参数错误");
  const ids = d.put.map(x => x.id).concat(d.del);
  if (new Set(ids).size !== ids.length) return err("参数错误");
  await splitTables(env);
  const m = await marker(env);
  if (!m || !/^\d+$/.test(h || "") || Number(h) !== m.v) return err("数据已在别处更新", 409);
  if (!admin && d.del.length) return err("只有管理员可以删除学生", 403);
  const idj = JSON.stringify(ids);
  const [had, oldLogs] = await env.DB.batch([
    env.DB.prepare("SELECT id, owner FROM crm_students WHERE id IN (SELECT value FROM json_each(?))").bind(idj),
    env.DB.prepare("SELECT sid, body FROM crm_logs WHERE sid IN (SELECT value FROM json_each(?))").bind(idj)
  ]);
  const owners = new Map(had.results.map(r => [r.id, r.owner]));
  if (!admin && d.put.some(x => owners.has(x.id) && owners.get(x.id) !== user)) return err("不能修改别人的学生", 403);
  // 跟进人：已有记录以服务器原值为准；老师新增的记录一律记为本人
  const by = new Map(oldLogs.results.map(r => { const l = JSON.parse(r.body); return [r.sid + "|" + l.ts + "|" + l.t, l.by]; }));
  for (const x of d.put) {
    x.owner = !admin ? user : typeof x.owner === "string" ? x.owner : owners.get(x.id) || "";
    for (const l of x.logs || []) {
      const k = x.id + "|" + l.ts + "|" + l.t;
      if (by.has(k)) l.by = by.get(k); else if (!admin) l.by = user;
    }
  }
  const cond = VER + " = ?", base = Number(h);
  const res = await env.DB.batch([
    ...["students"].concat(SUB).map(t => env.DB.prepare(`DELETE FROM crm_${t} WHERE ${t === "students" ? "id" : "sid"} IN (SELECT value FROM json_each(?)) AND ${cond}`).bind(idj, base)),
    ...inserts(env, d.put, cond, [base]),
    env.DB.prepare("UPDATE docs SET v = v + 1 WHERE k = ? AND v = ?").bind(VKEY, base)
  ]);
  return res[res.length - 1].meta.changes ? J({ ok: true, v: base + 1 }) : err("数据已在别处更新", 409);
}

/* ---------- 多校区（阶段 20）：学生的校区跟着负责人走，待分配的看 x.campus ---------- */
const HOME = "王家湾中心"; // 原有账号、学生和目标都归这个校区
const campusOf = rec => rec?.perm?.campus || HOME;
const inCampus = (map, x) => x.owner ? map[x.owner] || HOME : x.campus || HOME;
async function campusMap(env) {
  const map = {};
  let cursor;
  do {
    const r = await env.NOTES.list({ prefix: "user:", cursor });
    for (const k of r.keys) map[k.name.slice(5)] = campusOf(await getUser(env, k.name.slice(5)));
    cursor = r.list_complete ? null : r.cursor;
  } while (cursor);
  return map;
}
async function allStudents(env) {
  let body;
  if (env.DB) { await splitTables(env); if (await marker(env)) body = await readSplit(env, null); }
  body ||= (await readDoc(env, SHARED)).body;
  return JSON.parse(body || "[]");
}
async function campusSum(env, rec, admin, y, s) {
  const ms = SEASONS[s], map = await campusMap(env), all = await allStudents(env);
  const cfg = JSON.parse((await readDoc(env, "mktcfg")).body || "{}"), key = y + "-" + s;
  const from = `${y}-${String(ms[0]).padStart(2, "0")}-01`, to = new Date(Date.UTC(y, ms.at(-1), 0)).toISOString().slice(0, 10);
  const names = admin ? [...new Set([HOME, ...Object.values(map), ...all.map(x => inCampus(map, x))])] : [campusOf(rec)];
  const rows = names.map(c => {
    const list = all.filter(x => inCampus(map, x) === c);
    return { c, people: list.length, a: actuals(list, from, to), g: (c === HOME ? cfg.goals?.[key] : cfg.campusGoals?.[c]?.[key]) || {} };
  });
  return J({ home: HOME, rows, total: admin ? { people: all.length, a: actuals(all, from, to) } : null });
}

async function teacherNames(env) {
  const out = [];
  let cursor;
  do {
    const r = await env.NOTES.list({ prefix: "user:", cursor });
    for (const k of r.keys) {
      const name = k.name.slice(5), rec = await getUser(env, name);
      if (rec && statusOf(env, rec) === "active" && permOf(env, name, rec).crm) out.push(name);
    }
    cursor = r.list_complete ? null : r.cursor;
  } while (cursor);
  return out;
}
// 删除账号时，他负责的学生退回待分配（避免同名新账号接手）
async function unassign(env, name, campus) {
  if (env.DB) {
    await splitTables(env);
    if (await marker(env)) {
      await env.DB.batch([
        env.DB.prepare("UPDATE crm_students SET owner = '', body = json_set(body, '$.owner', '', '$.campus', ?) WHERE owner = ?").bind(campus, name),
        env.DB.prepare("UPDATE docs SET v = v + 1 WHERE k = ?").bind(VKEY)
      ]);
      return;
    }
  }
  for (let i = 0; i < 3; i++) {
    const d = await readDoc(env, SHARED);
    if (!d.body) return;
    const list = JSON.parse(d.body).map(x => x.owner === name ? { ...x, owner: "", campus } : x);
    if (await writeDoc(env, SHARED, JSON.stringify(list), d.v) !== null) return;
  }
  throw new Error("unassign failed");
}

/* ---------- 管理员与权限 ---------- */
// rec.st："pending" 待审批 | "disabled" 已停用 | 没有或 "active" 正常（老账号不受影响）
const QUOTA_DEF = 500, QUOTA_MAX = 10240; // MB
// 账号里的邮箱都经过验证码确认，所以可以用邮箱认定管理员
const isAdmin = (env, rec) => !!(env.ADMIN_EMAIL && rec && rec.e === mailOf(env.ADMIN_EMAIL));
const statusOf = (env, rec) => isAdmin(env, rec) ? "active" : (rec.st || "active");
function permOf(env, name, rec) {
  const p = rec.perm || { memo: true, music: true, upload: canUpload(env, name), quota: QUOTA_DEF };
  return isAdmin(env, rec) ? { memo: true, music: true, crm: true, upload: true, quota: p.quota } : p;
}
function cleanPerm(p) {
  const q = Math.floor(Number(p && p.quota));
  return { memo: !!(p && p.memo), music: !!(p && p.music), upload: !!(p && p.upload), crm: !!(p && p.crm), quota: q >= 0 ? Math.min(q, QUOTA_MAX) : QUOTA_DEF,
    campus: String(p && p.campus || "").trim().slice(0, 20) || HOME, lead: !!(p && p.lead) };
}
const STATUS_MSG = { pending: "账号正在等待管理员审批", disabled: "账号已被停用，请联系管理员" };

async function listUsers(env) {
  const out = [];
  let cursor;
  do {
    const r = await env.NOTES.list({ prefix: "user:", cursor });
    for (const k of r.keys) {
      const name = k.name.slice(5), rec = await getUser(env, name);
      if (!rec) continue;
      const used = (await songList(env, name)).reduce((n, x) => n + (x.size || 0), 0);
      out.push({ u: name, email: rec.e || null, st: statusOf(env, rec), admin: isAdmin(env, rec), perm: permOf(env, name, rec), used, at: rec.at || null });
    }
    cursor = r.list_complete ? null : r.cursor;
  } while (cursor);
  return out;
}
// 彻底删除账号和它的全部数据
async function removeUser(env, name, rec) {
  await unassign(env, name, campusOf(rec));
  for (const s of await songList(env, name)) await env.NOTES.delete(`song:${name}:${s.id}`);
  await env.NOTES.delete("data:" + name);
  await env.NOTES.delete("crm:" + name);
  await env.NOTES.delete("mkt:" + name);
  if (env.DB) { await table(env); await env.DB.prepare("DELETE FROM docs WHERE k IN (?, ?)").bind("data:" + name, "crm:" + name).run();
    await env.DB.prepare("DELETE FROM docs WHERE k = ?").bind("mkt:" + name).run(); }
  await env.NOTES.delete("fail:" + name);
  if (rec.e) await env.NOTES.delete("email:" + rec.e);
  await env.NOTES.delete("user:" + name);
}
async function adminAction(env, ctx, name, action, perm) {
  const rec = name && await getUser(env, name);
  if (!rec) return err("账号不存在", 404);
  if (isAdmin(env, rec)) return err("不能在这里修改管理员账号", 403);
  const st = statusOf(env, rec);
  const notify = (subject, text) => { if (rec.e) ctx.waitUntil(sendMail(env, rec.e, subject, text)); };
  const kick = o => Object.assign({}, rec, { sv: (rec.sv || 0) + 1 }, o); // sv 加 1 让已登录的设备失效

  if (action === "approve" || action === "perm") {
    perm = cleanPerm({ ...permOf(env, name, rec), ...perm });
    if (perm.campus !== campusOf(rec) && (await allStudents(env)).some(x => x.owner === name)) return err("他名下还有学生，请先转给原校区的其他老师，再改校区", 409);
  }

  if (action === "approve") {
    if (st !== "pending") return err("这个账号不在待审批状态", 409);
    await putUser(env, name, Object.assign({}, rec, { st: "active", perm: cleanPerm(perm) }));
    notify("注册申请已通过", `你的账号 ${name} 已通过审批，现在可以登录了。`);
  } else if (action === "reject") {
    if (st !== "pending") return err("这个账号不在待审批状态", 409);
    await removeUser(env, name, rec);
    notify("注册申请未通过", `你的账号 ${name} 的注册申请未通过。`);
  } else if (action === "perm") {
    if (st === "pending") return err("请先审批这个账号", 409);
    await putUser(env, name, Object.assign({}, rec, { perm: cleanPerm(perm) }));
  } else if (action === "disable") {
    if (st !== "active") return err("这个账号当前不能停用", 409);
    await putUser(env, name, kick({ st: "disabled" }));
  } else if (action === "enable") {
    if (st !== "disabled") return err("这个账号没有被停用", 409);
    await putUser(env, name, Object.assign({}, rec, { st: "active" }));
  } else if (action === "kick") {
    await putUser(env, name, kick());
  } else if (action === "delete") {
    await removeUser(env, name, rec);
  } else return err("参数错误");
  return J({ ok: true });
}

/* ---------- 登录会话 ---------- */
async function newSession(env, name, sv) {
  const t = hex(crypto.getRandomValues(new Uint8Array(32)));
  await env.NOTES.put("sess:" + t, JSON.stringify({ u: name, v: sv || 0 }), { expirationTtl: 2592000 }); // 30 天
  return t;
}
const tokenOf = req => (req.headers.get("Authorization") || "").replace("Bearer ", "");
async function who(req, env) {
  const t = tokenOf(req);
  if (!/^[0-9a-f]{64}$/.test(t)) return null;
  const raw = await env.NOTES.get("sess:" + t);
  if (!raw) return null;
  let s; try { s = JSON.parse(raw); } catch { s = null; }
  if (!s || typeof s !== "object") s = { u: raw, v: 0 }; // 兼容旧版会话
  const rec = await getUser(env, s.u);
  if (!rec || (rec.sv || 0) !== (s.v || 0)) return null; // 改密/重置后旧会话作废
  if (statusOf(env, rec) !== "active") return null;
  return { name: s.u, rec, t };
}

/* ---------- 邮箱验证码 ---------- */
async function bump(env, key, ttl, max) {
  const n = Number((await env.NOTES.get(key)) || 0);
  if (n >= max) return false;
  await env.NOTES.put(key, String(n + 1), { expirationTtl: ttl });
  return true;
}
async function sendMail(env, to, subject, text) {
  if (!env.RESEND_API_KEY || !env.MAIL_FROM) return "nocfg";
  try {
    const r = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { Authorization: "Bearer " + env.RESEND_API_KEY, "Content-Type": "application/json" },
      body: JSON.stringify({ from: env.MAIL_FROM, to: [to], subject, text })
    });
    return r.ok ? "ok" : "fail";
  } catch { return "fail"; }
}
const PURPOSE = { register: "注册账号", reset: "重置密码", bind: "绑定邮箱" };

// really=false：邮箱未注册的找回请求，只走一遍限流，不发信，对外表现一致
async function issueCode(env, req, purpose, e, extra, really = true) {
  const ip = req.headers.get("CF-Connecting-IP") || "0";
  if (!(await bump(env, "rl:ip:" + ip, 3600, 10))) return err("请求太频繁，请稍后再试", 429);
  if (await env.NOTES.get("cool:" + e)) return err("发送太频繁，请 60 秒后再试", 429);
  if (!(await bump(env, "rl:em:" + e, 3600, 5))) return err("该邮箱一小时内请求次数过多，请稍后再试", 429);
  await env.NOTES.put("cool:" + e, "1", { expirationTtl: 60 });
  if (!really) return J({ ok: true });

  let code;
  do { code = crypto.getRandomValues(new Uint32Array(1))[0]; } while (code >= 4294000000); // 去掉取模偏差
  code = String(code % 1000000).padStart(6, "0");
  const salt = hex(crypto.getRandomValues(new Uint8Array(8)));
  const exp = Date.now() + CODE_TTL * 1000;
  const key = `code:${purpose}:${e}`;
  await env.NOTES.put(key, JSON.stringify(Object.assign({ s: salt, h: await sha(`${salt}|${purpose}|${e}|${code}`), n: 0, exp }, extra || {})), { expirationTtl: CODE_TTL + 60 });

  const r = await sendMail(env, e, `验证码 ${code}（${PURPOSE[purpose]}）`,
    `你正在${PURPOSE[purpose]}，验证码：${code}\n\n${CODE_TTL / 60} 分钟内有效。如果不是你本人操作，请忽略这封邮件，并且不要把验证码告诉任何人。`);
  if (r !== "ok") {
    await env.NOTES.delete(key); await env.NOTES.delete("cool:" + e);
    return err(r === "nocfg" ? "邮件服务未配置，请联系管理员" : "邮件发送失败，请稍后再试", r === "nocfg" ? 500 : 502);
  }
  return J({ ok: true });
}
// 成功返回验证码记录（并作废），失败返回 null
async function verifyCode(env, purpose, e, code) {
  const key = `code:${purpose}:${e}`;
  const rec = JSON.parse((await env.NOTES.get(key)) || "null");
  if (!rec || Date.now() > rec.exp) { if (rec) await env.NOTES.delete(key); return null; }
  if (rec.n >= CODE_TRIES) { await env.NOTES.delete(key); return null; }
  const ok = same(await sha(`${rec.s}|${purpose}|${e}|${String(code || "").trim()}`), rec.h);
  if (!ok) {
    rec.n++;
    await env.NOTES.put(key, JSON.stringify(rec), { expiration: Math.ceil(rec.exp / 1000) + 60 });
    return null;
  }
  await env.NOTES.delete(key);
  return rec;
}
const BAD_CODE = "验证码错误或已过期";

/* ---------- 音乐（存在 KV，单个值上限 25MB） ---------- */
const SONG_MAX = 25 * 1024 * 1024;
// 可选变量 MUSIC_USERS="账号1,账号2"：只对还没在管理页面保存过权限的老账号生效
const canUpload = (env, u) => !env.MUSIC_USERS || env.MUSIC_USERS.split(",").map(nameOf).includes(u);
async function songList(env, user) {
  let out = [], cursor;
  do {
    const r = await env.NOTES.list({ prefix: `song:${user}:`, cursor });
    out = out.concat(r.keys.map(k => Object.assign({ id: k.name.split(":").pop() }, k.metadata)));
    cursor = r.list_complete ? null : r.cursor;
  } while (cursor);
  return out;
}
// 播放器不能带登录头，所以用 24 小时有效的专用链接参数，只能读歌
async function playSong(req, env, id) {
  const k = new URL(req.url).searchParams.get("k") || "";
  const v = /^[0-9a-f]{32}$/.test(k) && await env.NOTES.get("media:" + k);
  if (!v) return err("链接已过期", 401);
  const [user, sv] = v.split("|"), rec = await getUser(env, user);
  // 停用、删除或收回权限后，已发出的播放链接也要失效
  if (!rec || String(rec.sv || 0) !== sv || statusOf(env, rec) !== "active" || !permOf(env, user, rec).music) return err("链接已过期", 401);
  const r = await env.NOTES.getWithMetadata(`song:${user}:${id}`, { type: "arrayBuffer" });
  if (!r.value) return err("Not Found", 404);
  const size = r.value.byteLength;
  const h = { "Content-Type": (r.metadata && r.metadata.type) || "audio/mpeg", "Accept-Ranges": "bytes", "Cache-Control": "private, max-age=3600", "X-Content-Type-Options": "nosniff" };
  const m = /^bytes=(\d*)-(\d*)$/.exec(req.headers.get("Range") || "");
  if (m && (m[1] || m[2])) { // iPhone 播放需要支持分段读取
    const a = m[1] ? Number(m[1]) : Math.max(0, size - Number(m[2]));
    const b = m[1] && m[2] ? Math.min(Number(m[2]), size - 1) : size - 1;
    if (a > b) return new Response(null, { status: 416, headers: { "Content-Range": "bytes */" + size } });
    h["Content-Range"] = `bytes ${a}-${b}/${size}`;
    return new Response(r.value.slice(a, b + 1), { status: 206, headers: h });
  }
  return new Response(r.value, { headers: h });
}

/* ---------- 每日待办邮件（阶段 18） ---------- */
// 名单口径和 index.html 一致，改那边的规则时这里要一起改。日期一律按北京时间
const DAY = 864e5, SEASONS = { 寒: [1, 2], 春: [3, 4, 5, 6], 暑: [7, 8], 秋: [9, 10, 11, 12] };
const RATIO = { pre: { 寒: [40, 60], 春: [15, 10, 35, 30], 暑: [70, 30], 秋: [15, 5, 60, 20] }, rec: { 寒: [65, 35], 春: [25, 35, 25, 15], 暑: [65, 35], 秋: [25, 20, 30, 25] } };
const dayOf = ts => new Date(ts + 8 * 36e5).toISOString().slice(0, 10);
const bookOf = x => ({ init: Math.floor(Number(x.book ? x.book.init : x.left)) || 0, pays: x.book?.pays || [], uses: x.book?.uses || [] });
const paid = x => ["在读", "结课"].includes(x.status) || bookOf(x).pays.length > 0;

// 每节课按先缴先用折算单价（分）
function priced(x) {
  const b = bookOf(x), q = {}, out = [], key = r => r.subj || x.initSubj || "";
  if (b.init > 0) q[x.initSubj || ""] = [{ h: b.init, used: 0 }];
  for (const p of b.pays.filter(p => !p.undo && Number(p.hours) > 0).sort((a, c) => a.date.localeCompare(c.date) || a.ts - c.ts))
    (q[key(p)] ||= []).push({ h: Number(p.hours), used: 0, cents: Math.round(p.amount * 100) });
  for (const u of b.uses.filter(u => !u.undo).sort((a, c) => a.ts - c.ts)) {
    const l = (q[key(u)] || []).find(l => l.used < l.h);
    if (!l) continue;
    l.used++;
    if (l.cents !== undefined) out.push({ date: dayOf(u.ts), cents: Math.round(l.cents * l.used / l.h) - Math.round(l.cents * (l.used - 1) / l.h) });
  }
  return out;
}
function actuals(list, from, to) {
  const inR = d => d >= from && d <= to, seats = new Set();
  let pre = 0, rec = 0;
  for (const x of list) {
    for (const p of bookOf(x).pays) {
      if (p.undo || !inR(p.date)) continue;
      pre += Math.round((Number(p.amount) || 0) * 100);
      if (Number(p.hours) > 0 && p.amount > 0) seats.add(x.id + "|" + (p.subj || x.initSubj || ""));
    }
    for (const u of priced(x)) if (inR(u.date)) rec += u.cents;
  }
  return { pre: pre / 100, rec: rec / 100, n: seats.size };
}

function todoText(list, docs, cfg, now) {
  const today = dayOf(now), dd = d => Math.round((Date.parse(d) - Date.parse(today)) / DAY);
  const out = [];
  const group = (title, note) => {
    const L = list.map(x => [x, note(x)]).filter(p => p[1]);
    if (L.length) out.push(`【${title}】${L.length} 人`, ...L.slice(0, 30).map(([x, t]) => `  ${x.name}：${t}`), ...(L.length > 30 ? [`  另有 ${L.length - 30} 人，请到应用里查看`] : []), "");
  };
  const appts = f => x => (x.appts || []).filter(f).map(a => `${a.date === today ? "" : a.date.slice(5) + " "}${a.time || ""} ${a.kind}`).join("、");
  group("今天的预约", appts(a => !a.came && a.date === today));
  group("试听后要跟进", x => {
    const d = (x.appts || []).filter(a => a.kind === "试听" && a.came === "yes").map(a => a.date)
      .concat(x.logs.filter(l => l.type === "试听" && l.ok).map(l => dayOf(l.ts)))
      .filter(d => d < today && dd(d) >= -7).sort().at(-1);
    return d && !x.logs.some(l => ["电话", "微信"].includes(l.type) && dayOf(l.ts) > d) && !bookOf(x).pays.some(p => !p.undo && p.date >= d) ? d.slice(5) + " 试听过" : "";
  });
  group("到访还没记录", appts(a => !a.came && a.date < today));
  group("该跟进了", x => !x.next || x.next > today ? "" : x.next === today ? "今天" : `逾期 ${-dd(x.next)} 天`);
  group("意向学生久未联系", x => {
    const t = Math.max(x.id, ...x.logs.filter(l => !l.t.startsWith("转交：")).map(l => l.ts));
    return x.status === "意向" && now - t > 14 * DAY ? Math.floor((now - t) / DAY) + " 天" : "";
  });
  const uses = x => bookOf(x).uses.filter(u => !u.undo).map(u => u.ts).sort((a, b) => a - b);
  group("该续费了", x => {
    if (x.status !== "在读") return "";
    const u = uses(x).filter(t => t > now - 56 * DAY);
    if (u.length < 2 || u.at(-1) === u[0]) return x.left <= 3 ? `剩 ${x.left} 课时` : "";
    const end = u.at(-1) + Math.max(0, x.left) * (u.at(-1) - u[0]) / (u.length - 1);
    return x.left <= 0 || end <= now + 21.5 * DAY ? `剩 ${x.left} 课时，约 ${dayOf(end)} 用完` : "";
  });
  group("消课跟进", x => {
    if (x.status !== "在读") return "";
    const u = uses(x);
    if (x.absent > (u.at(-1) || 0) && !x.logs.some(l => l.ts > x.absent)) return "缺课待跟进";
    const n = Math.floor((now - (u.at(-1) || x.enrolled || x.id)) / DAY);
    return n > 14 ? n + " 天没上课" : "";
  });
  group("节点提醒", x => {
    if (x.status !== "在读") return "";
    const n = uses(x).length, set = cfg.nodes || {};
    const due = n >= 3 && n <= 8 && !x.nodes?.["三次课回访"] ? ["三次课回访"] : [];
    return due.concat(["满意度问卷", "家长会", "家长面谈"].filter(k => set[k] && dd(set[k]) <= 7 && !x.nodes?.[k + " " + set[k]])).join("、");
  });
  group("待加私信", x => x.wx === "待加" && !paid(x) ? x.source || "未填渠道" : "");
  const open = docs.flatMap(d => (d.groups || []).map(g => [g.name, ["早", "中", "晚"].filter((_, i) => !d.days?.[today + "|" + g.name]?.m[i])])).filter(g => g[1].length);
  if (open.length) out.push("【今天要做的社群宣传】", ...open.map(([n, m]) => `  ${n}：${m.join("、")}`), "");
  return out.length ? out.join("\n") : "今天没有待办。\n";
}

// 昨日动作：同一学生同一天的同类动作只算一次
function actText(list, who, cfg, now) {
  const y = dayOf(now - DAY), mon = dayOf(now - DAY - ((new Date(y).getUTCDay() + 6) % 7) * DAY);
  const count = from => {
    const names = ["call", "pr", "exp", "expBack", "conv", "convBack", "kk", "old", "inv"];
    const S = Object.fromEntries(names.map(k => [k, new Set()])), inR = d => d >= from && d <= y;
    for (const x of list) {
      for (const l of x.logs) {
        const d = dayOf(l.ts);
        if (!inR(d) || (who !== "*" && (l.by || x.owner || "") !== who)) continue;
        const k = x.id + "|" + d;
        if (l.type === "电话" && l.ok) S.call.add(k);
        if (l.pr) S.pr.add(k);
        if ((l.type === "试听" || l.type === "到访") && l.ok) S[l.back ? "expBack" : "exp"].add(k);
        if (l.kk) S.kk.add(x.id);
        if (["电话", "微信", "到访"].includes(l.type) && !l.t.endsWith("未回应") && paid(x)) { S.old.add(x.id); if (l.inv) S.inv.add(x.id); }
      }
      if (who !== "*" && (x.owner || "") !== who) continue;
      for (const p of bookOf(x).pays) {
        if (p.undo || !(Number(p.hours) > 0) || !(p.amount > 0) || !inR(p.date)) continue;
        if (["常规招新", "3343 转化", "520", "转介绍", "一对一"].includes(p.prog)) S.conv.add(x.id);
        else if (p.prog === "老生回流") S.convBack.add(x.id);
      }
    }
    return k => S[k].size;
  };
  const D = count(y), W = count(mon), people = who === "*" ? Math.max(1, new Set(list.map(x => x.owner).filter(Boolean)).size) : 1;
  const std = { call: 30, pr: 2, exp: 4, expBack: 6, conv: 2, convBack: 3, kk: 4, old: 20, inv: 1, ...cfg.act };
  const day = [["call", "有效外呼"], ["pr", "诺到"]], week = [["exp", "有效体验"], ["expBack", "有效体验（老生回流）"], ["conv", "转正价"], ["convBack", "转正价（老生回流）"], ["kk", "扩科邀约"], ["old", "老生沟通"], ["inv", "意向家长"]];
  return [`【昨日动作】${y}${who === "*" ? "（全部合计）" : ""}`, ...day.map(([k, l]) => `  ${l}：${D(k)} / ${std[k] * people}`),
    "  截至昨日的本周累计：", ...week.map(([k, l]) => `  ${l}：${W(k)} / ${std[k] * people}`), ""].join("\n");
}

function goalText(list, cfg, now, admin) {
  const today = dayOf(now), y = Number(today.slice(0, 4)), m = Number(today.slice(5, 7));
  const s = Object.keys(SEASONS).find(k => SEASONS[k].includes(m)), ms = SEASONS[s], g = (admin && cfg.goals?.[y + "-" + s]) || {};
  const range = (a, b) => [`${y}-${String(a).padStart(2, "0")}-01`, new Date(Date.UTC(y, b, 0)).toISOString().slice(0, 10)];
  const num = v => Number(v).toLocaleString("zh-CN", { maximumFractionDigits: 2 });
  const block = (title, a, goal) => [title, ...[["pre", "预收", " 元"], ["rec", "确收", " 元"], ["n", "人次", ""]].map(([k, l, u]) => {
    const t = goal(k);
    return `  ${l}：${num(a[k])}${u}` + (!t ? "（未设目标）" : ` / ${num(t)}${u}，${a[k] >= t ? "已完成" : "差 " + num(t - a[k]) + u}`);
  })];
  const month = k => g.months?.[m]?.[k] || (RATIO[k] && g[k] ? Math.round(g[k] * RATIO[k][s][ms.indexOf(m)] / 100) : 0);
  return [`【目标差额】${admin ? "" : "（只统计你负责的学生）"}`, ...block(`${m} 月`, actuals(list, ...range(m, m)), month),
    ...block(`${s}季`, actuals(list, ...range(ms[0], ms.at(-1))), k => g[k]), ""].join("\n");
}

async function dailyMail(env, now) {
  let body;
  if (env.DB) { await splitTables(env); if (await marker(env)) body = await readSplit(env, null); }
  body ||= (await readDoc(env, SHARED)).body;
  if (!body) return console.log("每日邮件：还没有学生资料");
  const all = JSON.parse(body), json = async k => JSON.parse((await readDoc(env, k)).body || "null");
  const cfg = (await json("mktcfg")) || {};
  const map = await campusMap(env);
  for (const name of await teacherNames(env)) {
    const rec = await getUser(env, name);
    if (!rec.e) continue;
    const admin = isAdmin(env, rec), list = admin ? all : all.filter(x => x.owner === name);
    const owners = admin ? [...new Set([name, ...all.map(x => x.owner).filter(Boolean)])] : [name];
    const docs = (await Promise.all(owners.map(n => json("mkt:" + n)))).filter(Boolean);
    const text = [todoText(list, docs, cfg, now), actText(list, admin ? "*" : name, cfg, now), goalText(admin ? list.filter(x => inCampus(map, x) === HOME) : list, cfg, now, admin)].join("\n");
    console.log("每日邮件", name, await sendMail(env, rec.e, `${dayOf(now).slice(5)} 今日待办`, text));
    await new Promise(r => setTimeout(r, 600)); // Resend 限制发送频率
  }
}

/* ---------- 路由 ---------- */
export default {
  // 定时任务：发送每日待办邮件
  async scheduled(event, env, ctx) {
    ctx.waitUntil(dailyMail(env, event.scheduledTime));
  },
  async fetch(req, env, ctx) {
    const path = new URL(req.url).pathname;
    if (!path.startsWith("/api/")) return new Response("Not Found", { status: 404 });
    const post = req.method === "POST";
    const body = async () => (await req.json().catch(() => ({}))) || {};

    // 发送验证码（注册 / 找回密码）
    if (path === "/api/code" && post) {
      const { email, purpose } = await body(), e = mailOf(email);
      if (!emailOk(e)) return err("邮箱格式不对");
      if (purpose === "register") {
        if (await env.NOTES.get("email:" + e)) return err("该邮箱已被注册", 409);
        return issueCode(env, req, "register", e);
      }
      if (purpose === "reset") {
        const exists = !!(await env.NOTES.get("email:" + e));
        return issueCode(env, req, "reset", e, null, exists); // 不暴露邮箱是否注册过
      }
      return err("参数错误");
    }

    if (path === "/api/register" && post) {
      const { u, p, email, code, legacy } = await body(), name = nameOf(u), e = mailOf(email);
      if (!/^[a-z0-9_\u4e00-\u9fa5]{3,20}$/.test(name)) return err("账号需 3 到 20 位，可用字母、数字、下划线或汉字");
      if (!pwOk(p)) return err("密码需 6 到 " + PW_MAX + " 位");
      if (!emailOk(e)) return err("邮箱格式不对");
      if (await env.NOTES.get("user:" + name)) return err("账号已被注册", 409);
      if (await env.NOTES.get("email:" + e)) return err("该邮箱已被注册", 409);
      if (!(await verifyCode(env, "register", e, code))) return err(BAD_CODE, 400);
      // 只有管理员邮箱直接通过，其余一律待审批。sv 用时间起步，避免同名账号删除重建后旧登录复活
      const admin = isAdmin(env, { e });
      const rec = await withPassword({ e, st: admin ? "active" : "pending", at: Date.now(), sv: Date.now(), perm: { memo: true, music: true, upload: admin, quota: QUOTA_DEF } }, String(p));
      await putUser(env, name, rec);
      await env.NOTES.put("email:" + e, name);
      if (legacy && String(legacy).length >= 6 && !/^(user|sess|data|fail|code|cool|rl|email|song|media|crm):/.test(legacy)) {
        const old = await env.NOTES.get(String(legacy));
        if (old) await env.NOTES.put("data:" + name, old);
      }
      if (!admin) {
        if (env.ADMIN_EMAIL) ctx.waitUntil(sendMail(env, mailOf(env.ADMIN_EMAIL), "有新的注册申请", `账号：${name}\n邮箱：${e}\n\n请登录后进入“账号管理”审批。`));
        return J({ pending: true });
      }
      return J({ token: await newSession(env, name, rec.sv), u: name });
    }

    if (path === "/api/login" && post) {
      const { u, p } = await body(), name = nameOf(u);
      const rec = await getUser(env, name);
      const r = await guardedCheck(env, name, rec, p);
      if (r === "locked") return err("尝试次数过多，请 15 分钟后再试", 429);
      if (r !== "ok") return err("账号或密码错误", 401);
      const st = statusOf(env, rec); // 密码正确后才提示状态，避免被用来探测账号
      if (st !== "active") return err(STATUS_MSG[st], 403);
      return J({ token: await newSession(env, name, rec.sv), u: name });
    }

    // 找回密码：邮箱 + 验证码 + 新密码
    if (path === "/api/reset" && post) {
      const { email, code, nw } = await body(), e = mailOf(email);
      if (!emailOk(e)) return err("邮箱格式不对");
      if (!pwOk(nw)) return err("新密码需 6 到 " + PW_MAX + " 位");
      if (!(await verifyCode(env, "reset", e, code))) return err(BAD_CODE, 400);
      const name = await env.NOTES.get("email:" + e), rec = name && await getUser(env, name);
      if (!rec) return err(BAD_CODE, 400);
      await putUser(env, name, await withPassword(rec, String(nw)));
      await env.NOTES.delete("fail:" + name);
      return J({ ok: true });
    }

    if (path === "/api/logout" && post) {
      const t = tokenOf(req);
      if (/^[0-9a-f]{64}$/.test(t)) await env.NOTES.delete("sess:" + t);
      return J({ ok: true });
    }

    const song = /^\/api\/songs\/([0-9a-z-]+)$/.exec(path);
    if (song && req.method === "GET") return playSong(req, env, song[1]);

    const me = await who(req, env);
    if (!me) return err("未登录或登录已过期", 401);
    const user = me.name;
    const perm = permOf(env, user, me.rec);
    const noAccess = () => err("这个账号没有使用该功能的权限", 403);

    if (path.startsWith("/api/admin/")) {
      if (!isAdmin(env, me.rec)) return err("需要管理员权限", 403);
      if (path === "/api/admin/users" && req.method === "GET") return J({ users: await listUsers(env) });
      if (path === "/api/admin/user" && post) {
        const { u, action, perm } = await body();
        return adminAction(env, ctx, nameOf(u), action, perm);
      }
      return err("Not Found", 404);
    }

    if (path === "/api/me" && req.method === "GET") {
      return J({ u: user, email: me.rec.e ? mask(me.rec.e) : null, admin: isAdmin(env, me.rec), perm });
    }

    // 修改密码：需要旧密码；成功后其他设备全部退出，本机换发新 token
    if (path === "/api/passwd" && post) {
      const { old, nw } = await body();
      if (!pwOk(nw)) return err("新密码需 6 到 " + PW_MAX + " 位");
      const r = await guardedCheck(env, user, me.rec, old);
      if (r === "locked") return err("尝试次数过多，请 15 分钟后再试", 429);
      if (r !== "ok") return err("当前密码不对", 403);
      const rec = await withPassword(me.rec, String(nw));
      await putUser(env, user, rec);
      await env.NOTES.delete("sess:" + me.t);
      return J({ ok: true, token: await newSession(env, user, rec.sv) });
    }

    // 绑定 / 更换邮箱：给新邮箱发验证码
    if (path === "/api/email/code" && post) {
      const { email } = await body(), e = mailOf(email);
      if (!emailOk(e)) return err("邮箱格式不对");
      if (e === me.rec.e) return err("这已经是当前绑定的邮箱");
      if (await env.NOTES.get("email:" + e)) return err("该邮箱已被其他账号使用", 409);
      return issueCode(env, req, "bind", e, { u: user });
    }
    // 需要当前密码 + 新邮箱验证码，防止被盗的登录状态直接改走找回渠道
    if (path === "/api/email/bind" && post) {
      const { email, code, p } = await body(), e = mailOf(email);
      if (!emailOk(e)) return err("邮箱格式不对");
      const r = await guardedCheck(env, user, me.rec, p);
      if (r === "locked") return err("尝试次数过多，请 15 分钟后再试", 429);
      if (r !== "ok") return err("当前密码不对", 403);
      const c = await verifyCode(env, "bind", e, code);
      if (!c || c.u !== user) return err(BAD_CODE, 400);
      if (await env.NOTES.get("email:" + e)) return err("该邮箱已被其他账号使用", 409);
      if (me.rec.e) await env.NOTES.delete("email:" + me.rec.e);
      await putUser(env, user, Object.assign({}, me.rec, { e }));
      await env.NOTES.put("email:" + e, user);
      return J({ ok: true, email: mask(e) });
    }

    // 解绑邮箱：需要当前密码。解绑后将无法通过邮箱找回密码
    if (path === "/api/email/unbind" && post) {
      const { p } = await body();
      if (!me.rec.e) return err("当前没有绑定邮箱");
      const r = await guardedCheck(env, user, me.rec, p);
      if (r === "locked") return err("尝试次数过多，请 15 分钟后再试", 429);
      if (r !== "ok") return err("当前密码不对", 403);
      await env.NOTES.delete("email:" + me.rec.e);
      const rec = Object.assign({}, me.rec); delete rec.e;
      await putUser(env, user, rec);
      return J({ ok: true });
    }

    if ((song || path === "/api/songs") && !perm.music) return noAccess();
    if (path === "/api/songs" && req.method === "GET") {
      const k = hex(crypto.getRandomValues(new Uint8Array(16)));
      await env.NOTES.put("media:" + k, user + "|" + (me.rec.sv || 0), { expirationTtl: 86400 });
      return J({ k, songs: await songList(env, user) });
    }
    if (path === "/api/songs" && post) {
      if (!perm.upload) return err("这个账号没有上传权限", 403);
      if (Number(req.headers.get("Content-Length")) > SONG_MAX) return err("单首歌不能超过 25MB", 413);
      const data = await req.arrayBuffer();
      if (!data.byteLength || data.byteLength > SONG_MAX) return err("单首歌不能超过 25MB", 413);
      const used = (await songList(env, user)).reduce((n, x) => n + (x.size || 0), 0);
      if (used + data.byteLength > perm.quota * 1024 * 1024) return err("云端空间已满", 413);
      const id = Date.now() + "-" + hex(crypto.getRandomValues(new Uint8Array(4)));
      const name = (new URL(req.url).searchParams.get("name") || "未命名").slice(0, 100);
      const sent = req.headers.get("Content-Type") || "";
      const meta = { name, type: /^audio\/[\w.+-]+$/.test(sent) ? sent : "audio/mpeg", size: data.byteLength };
      await env.NOTES.put(`song:${user}:${id}`, data, { metadata: meta });
      return J(Object.assign({ id }, meta));
    }
    if (song && req.method === "DELETE") {
      await env.NOTES.delete(`song:${user}:${song[1]}`);
      return J({ ok: true });
    }

    // 学生管理：共享名单，管理员看全部，老师只看自己负责的
    if (path === "/api/students") {
      if (!perm.crm) return noAccess();
      const admin = isAdmin(env, me.rec);
      if (env.DB) {
        const m = await ensureSplit(env, user, admin);
        if (!m) return err("请管理员先打开一次学生管理", 409);
        if (req.method === "GET") {
          const info = { v: m.v, me: user, admin, split: true, teachers: admin ? await teacherNames(env) : [], lead: !!me.rec.perm?.lead, campuses: admin ? await campusMap(env) : {}, ...(admin && { migrated: JSON.parse(m.body) }) };
          return new Response(`{"students":${await readSplit(env, admin ? null : user)},` + JSON.stringify(info).slice(1), { headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
        }
        if (req.method === "PATCH") return patchStudents(req, env, user, admin);
        return err("页面版本过旧，请刷新后再试", 409);
      }
      if (req.method === "GET") {
        const d = await readStudents(env, user, admin);
        if (!d.body) return err("请管理员先打开一次学生管理", 409);
        const all = JSON.parse(d.body);
        return J({ students: admin ? all : all.filter(x => x.owner === user), v: d.v, me: user, admin, teachers: admin ? await teacherNames(env) : [], lead: !!me.rec.perm?.lead, campuses: admin ? await campusMap(env) : {} });
      }
      if (req.method === "PUT") return saveStudents(req, env, user, admin);
    }
    if (path === "/api/campus" && req.method === "GET") {
      const admin = isAdmin(env, me.rec), q = new URL(req.url).searchParams, y = q.get("y") || "", s = q.get("s") || "";
      if (!perm.crm || !(admin || me.rec.perm?.lead)) return noAccess();
      if (!/^\d{4}$/.test(y) || !Object.hasOwn(SEASONS, s)) return err("参数错误");
      return campusSum(env, me.rec, admin, Number(y), s);
    }
    // 市场记录：每个账号一份，设置全校共用。管理员看全部、可改设置，老师只读写自己的
    if (path === "/api/market") {
      if (!perm.crm) return noAccess();
      const admin = isAdmin(env, me.rec), q = new URL(req.url).searchParams;
      if (req.method === "GET") {
        const get = async k => { const d = await readDoc(env, k); return { v: d.v, body: d.body ? JSON.parse(d.body) : null }; };
        const names = new Set([user]);
        if (admin) {
          for (const n of await teacherNames(env)) names.add(n);
          if (env.DB) { // 停用或收回权限的账号，以前录的数量仍计入汇总
            await table(env);
            const r = await env.DB.prepare("SELECT k FROM docs WHERE k LIKE 'mkt:%'").all();
            for (const row of r.results) names.add(row.k.slice(4));
          }
        }
        const docs = Object.fromEntries(await Promise.all([...names].map(async n => [n, await get("mkt:" + n)])));
        const shared = await get("mktcfg");
        if (!admin && shared.body) delete shared.body.campusGoals; // 别的校区目标不下发
        return J({ me: user, cfg: shared, docs });
      }
      if (req.method === "PUT") {
        const obj = x => typeof x === "object" && !Array.isArray(x);
        if (q.has("cfg")) return admin ? saveDoc(req, env, "mktcfg", obj) : noAccess();
        const u = q.get("u") || user;
        if (u !== user && !(admin && await getUser(env, u))) return noAccess();
        return saveDoc(req, env, "mkt:" + u, x => obj(x) && Array.isArray(x.counts) && Array.isArray(x.groups) && obj(x.days || 0));
      }
    }
    if (path === "/api/notes") {
      if (!perm.memo) return noAccess();
      if (req.method === "GET") {
        const d = await readDoc(env, "data:" + user);
        return new Response(d.body || "{}", { headers: { "Content-Type": "application/json", "Cache-Control": "no-store", "X-Version": String(d.v) } });
      }
      if (req.method === "PUT") return saveDoc(req, env, "data:" + user, x => typeof x === "object");
    }
    return err("Not Found", 404);
  },
};
