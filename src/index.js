export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    try {
      if (path === "/api/health") {
        return Response.json({ ok: true, ts: Date.now() });
      }

      if (path.startsWith("/api/kv/")) {
        if (!env.kv) {
          return Response.json({ ok: false, error: "KV binding 'kv' missing" }, { status: 500 });
        }
        const key = decodeURIComponent(path.slice("/api/kv/".length));
        if (request.method === "GET") {
          const val = await env.kv.get(key);
          return Response.json({ ok: true, key, value: val });
        }
        if (request.method === "PUT" || request.method === "POST") {
          const body = await request.text();
          await env.kv.put(key, body);
          return Response.json({ ok: true, key, written: true });
        }
        if (request.method === "DELETE") {
          await env.kv.delete(key);
          return Response.json({ ok: true, key, deleted: true });
        }
        return Response.json({ ok: false, error: "method not allowed" }, { status: 405 });
      }

      return Response.json({ ok: false, error: "not found", path }, { status: 404 });
    } catch (e) {
      return Response.json({ ok: false, error: String(e && e.stack || e) }, { status: 500 });
    }
  },
};