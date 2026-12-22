/*
 * 部署前需要配置（Workers → Settings → Variables and Secrets）：
 *   KV 绑定：NOTES（原来就有）
 *   Secret：RESEND_API_KEY   —— Resend 的 API Key（https://resend.com）
 *   变量：  MAIL_FROM        —— 发件人，如 "备忘录 <noreply@你的域名>"（域名需在 Resend 验证）
 * 没配置这两项时，发验证码会返回“邮件服务未配置”，注册和找回密码将不可用。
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
const USER_MAX = 500 * 1024 * 1024; // 每个账号的总容量
// 可选变量 MUSIC_USERS="账号1,账号2"：设置后只有这些账号能上传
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
  const user = /^[0-9a-f]{32}$/.test(k) && await env.NOTES.get("media:" + k);
  if (!user) return err("链接已过期", 401);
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

/* ---------- 路由 ---------- */
export default {
  async fetch(req, env) {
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
      const rec = await withPassword({ e }, String(p));
      await putUser(env, name, rec);
      await env.NOTES.put("email:" + e, name);
      if (legacy && String(legacy).length >= 6 && !/^(user|sess|data|fail|code|cool|rl|email|song|media):/.test(legacy)) {
        const old = await env.NOTES.get(String(legacy));
        if (old) await env.NOTES.put("data:" + name, old);
      }
      return J({ token: await newSession(env, name, rec.sv), u: name });
    }

    if (path === "/api/login" && post) {
      const { u, p } = await body(), name = nameOf(u);
      const rec = await getUser(env, name);
      const r = await guardedCheck(env, name, rec, p);
      if (r === "locked") return err("尝试次数过多，请 15 分钟后再试", 429);
      if (r !== "ok") return err("账号或密码错误", 401);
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

    if (path === "/api/me" && req.method === "GET") {
      return J({ u: user, email: me.rec.e ? mask(me.rec.e) : null });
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

    if (path === "/api/songs" && req.method === "GET") {
      const k = hex(crypto.getRandomValues(new Uint8Array(16)));
      await env.NOTES.put("media:" + k, user, { expirationTtl: 86400 });
      return J({ k, songs: await songList(env, user) });
    }
    if (path === "/api/songs" && post) {
      if (!canUpload(env, user)) return err("这个账号没有上传权限", 403);
      if (Number(req.headers.get("Content-Length")) > SONG_MAX) return err("单首歌不能超过 25MB", 413);
      const data = await req.arrayBuffer();
      if (!data.byteLength || data.byteLength > SONG_MAX) return err("单首歌不能超过 25MB", 413);
      const used = (await songList(env, user)).reduce((n, x) => n + (x.size || 0), 0);
      if (used + data.byteLength > USER_MAX) return err("云端空间已满", 413);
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

    if (path === "/api/notes") {
      if (req.method === "GET") {
        return new Response((await env.NOTES.get("data:" + user)) || "{}", { headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
      }
      if (req.method === "PUT") {
        const t = await req.text();
        if (t.length > 2000000) return err("数据太大", 413);
        await env.NOTES.put("data:" + user, t);
        return J({ ok: true });
      }
    }
    return err("Not Found", 404);
  },
};
