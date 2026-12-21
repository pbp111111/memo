export async function onRequest({ request, env }) {
  const key = new URL(request.url).searchParams.get("k");
  if (!key || key.length < 6) return new Response("口令至少6位", { status: 400 });

  if (request.method === "GET") {
    const data = await env.NOTES.get(key);
    return new Response(data || "[]", { headers: { "Content-Type": "application/json" } });
  }
  if (request.method === "PUT") {
    await env.NOTES.put(key, await request.text());
    return new Response("ok");
  }
  return new Response("Method Not Allowed", { status: 405 });
}
