const json = (data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json" } });

export default {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);
    if (request.method === "GET" && pathname === "/health") {
      return json({ ok: true, model: env.MODEL, key: Boolean(env.GROQ_API_KEY) });
    }
    if (request.method !== "POST" || pathname !== "/v1/chat/completions") {
      return json({ error: "Not found" }, 404);
    }
    if (request.headers.get("Authorization") !== `Bearer ${env.APP_TOKEN}`) {
      return json({ error: "This relay only serves the DiagnostIQ app." }, 401);
    }
    if (!env.GROQ_API_KEY) {
      return json({ error: "The built-in AI is not set up yet." }, 503);
    }
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    const [mine, all] = await Promise.all([env.PER_IP.limit({ key: ip }), env.GLOBAL.limit({ key: "all" })]);
    if (!mine.success || !all.success) {
      return json({ error: "DiagnostIQ's built-in AI is busy. Wait a minute, or add your own API key in Settings." }, 429);
    }
    const text = await request.text();
    if (text.length > Number(env.MAX_BODY)) {
      return json({ error: "This request is too large for the built-in AI." }, 413);
    }
    let body;
    try {
      body = JSON.parse(text);
    } catch {
      return json({ error: "The request is not valid JSON." }, 400);
    }
    const messages = (Array.isArray(body.messages) ? body.messages : [])
      .filter((m) => m && (m.role === "system" || m.role === "user") && typeof m.content === "string")
      .slice(0, 4)
      .map((m) => ({ role: m.role, content: m.content }));
    if (!messages.some((m) => m.role === "user")) {
      return json({ error: "The request has no question in it." }, 400);
    }
    const temperature = Math.min(Math.max(Number(body.temperature ?? 0.2) || 0, 0), 1);
    const payload = JSON.stringify({ model: env.MODEL, messages, temperature, max_completion_tokens: Number(env.MAX_TOKENS) });
    let upstream = null;
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        upstream = await fetch(env.UPSTREAM, {
          method: "POST",
          headers: { "Content-Type": "application/json", Authorization: `Bearer ${env.GROQ_API_KEY}` },
          body: payload,
          signal: AbortSignal.timeout(25000),
        });
      } catch {
        upstream = null;
        continue;
      }
      if (upstream.status < 500) break;
    }
    if (!upstream) {
      return json({ error: "The AI service did not answer in time. Try again in a moment." }, 504);
    }
    if (!upstream.ok) {
      const status = upstream.status === 429 ? 429 : 502;
      const error = status === 429
        ? "DiagnostIQ's built-in AI has reached its limit for now. Try again later, or add your own API key in Settings."
        : `The AI service returned an error (${upstream.status}).`;
      return json({ error }, status);
    }
    return new Response(await upstream.text(), { headers: { "Content-Type": "application/json" } });
  },
};
