export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname !== "/api/notes") {
      return new Response("Not Found", { status: 404 });
    }

    const key = url.searchParams.get("k");
    if (!key || key.length < 6) {
      return new Response("口令至少6位", { status: 400 });
    }

    if (request.method === "GET") {
      const data = await env.NOTES.get(key);
      return new Response(data || "[]", {
        headers: { "Content-Type": "application/json" },
      });
    }
    if (request.method === "PUT") {
      await env.NOTES.put(key, await request.text());
      return new Response("ok");
    }
    return new Response("Method Not Allowed", { status: 405 });
  },
};
