const enc = new TextEncoder();
const ITER = 50000; // 如果日志出现 CPU 超限（错误 1102），可调低；已注册账号会按各自记录的次数验证
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
const unhex = s => new Uint8Array(s.match(/../g).map(h => parseInt(h, 16)));
const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { "Content-Type": "application/json" } });
const err = (m, s = 400) => J({ error: m }, s);
const same = (a, b) => { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; };

async function hash(p, salt, iterations) {
  const k = await crypto.subtle.importKey("raw", enc.encode(p), "PBKDF2", false, ["deriveBits"]);
  return hex(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, k, 256));
}
async function newSession(env, u) {
  const t = hex(crypto.getRandomValues(new Uint8Array(32)));
  await env.NOTES.put("sess:" + t, u, { expirationTtl: 2592000 }); // 30 天
  return t;
}
const tokenOf = req => (req.headers.get("Authorization") || "").replace("Bearer ", "");
async function who(req, env) {
  const t = tokenOf(req);
  return /^[0-9a-f]{64}$/.test(t) ? await env.NOTES.get("sess:" + t) : null;
}
async function makeRecord(p) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return JSON.stringify({ s: hex(salt), i: ITER, h: await hash(p, salt, ITER) });
}
async function check(env, name, p) {
  const rec = JSON.parse((await env.NOTES.get("user:" + name)) || "null");
  return !!rec && same(await hash(String(p || ""), unhex(rec.s), rec.i || ITER), rec.h);
}
const nameOf = u => String(u || "").trim().toLowerCase();

export default {
  async fetch(req, env) {
    const path = new URL(req.url).pathname;
    if (!path.startsWith("/api/")) return new Response("Not Found", { status: 404 });
    const post = req.method === "POST";
    const body = async () => (await req.json().catch(() => ({}))) || {};

    if (path === "/api/register" && post) {
      const { u, p, legacy } = await body(), name = nameOf(u);
      if (!/^[a-z0-9_\u4e00-\u9fa5]{3,20}$/.test(name)) return err("账号需 3 到 20 位，可用字母、数字、下划线或汉字");
      if (!p || String(p).length < 6) return err("密码至少 6 位");
      if (await env.NOTES.get("user:" + name)) return err("账号已被注册", 409);
      await env.NOTES.put("user:" + name, await makeRecord(String(p)));
      if (legacy && String(legacy).length >= 6 && !/^(user|sess|data|fail):/.test(legacy)) {
        const old = await env.NOTES.get(String(legacy));
        if (old) await env.NOTES.put("data:" + name, old);
      }
      return J({ token: await newSession(env, name), u: name });
    }

    if (path === "/api/login" && post) {
      const { u, p } = await body(), name = nameOf(u), fk = "fail:" + name;
      const fails = Number((await env.NOTES.get(fk)) || 0);
      if (fails >= 5) return err("尝试次数过多，请 15 分钟后再试", 429);
      if (!(await check(env, name, p))) {
        await env.NOTES.put(fk, String(fails + 1), { expirationTtl: 900 });
        return err("账号或密码错误", 401);
      }
      await env.NOTES.delete(fk);
      return J({ token: await newSession(env, name), u: name });
    }

    if (path === "/api/logout" && post) {
      const t = tokenOf(req);
      if (/^[0-9a-f]{64}$/.test(t)) await env.NOTES.delete("sess:" + t);
      return J({ ok: true });
    }

    const user = await who(req, env);
    if (!user) return err("未登录或登录已过期", 401);

    if (path === "/api/passwd" && post) {
      const { old, nw } = await body();
      if (!nw || String(nw).length < 6) return err("新密码至少 6 位");
      if (!(await check(env, user, old))) return err("当前密码不对", 401);
      await env.NOTES.put("user:" + user, await makeRecord(String(nw)));
      return J({ ok: true });
    }

    if (path === "/api/notes") {
      if (req.method === "GET") {
        return new Response((await env.NOTES.get("data:" + user)) || "{}", { headers: { "Content-Type": "application/json" } });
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
