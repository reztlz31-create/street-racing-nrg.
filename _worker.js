function unauthorized() {
  return new Response("Accès privé — Street Racing NRG", {
    status: 401,
    headers: {
      "WWW-Authenticate": 'Basic realm="Street Racing NRG — Accès privé", charset="UTF-8"',
      "Cache-Control": "no-store"
    }
  });
}

function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export default {
  async fetch(request, env) {
    const expectedPassword = env.NRG_PASSWORD;
    if (!expectedPassword) {
      return new Response("Configuration requise : ajoute le secret NRG_PASSWORD dans Cloudflare Pages.", {
        status: 503,
        headers: { "Cache-Control": "no-store" }
      });
    }

    const auth = request.headers.get("Authorization") || "";
    if (!auth.startsWith("Basic ")) return unauthorized();

    let decoded = "";
    try {
      decoded = atob(auth.slice(6));
    } catch {
      return unauthorized();
    }

    const colon = decoded.indexOf(":");
    if (colon < 0) return unauthorized();

    const username = decoded.slice(0, colon);
    const password = decoded.slice(colon + 1);

    if (!safeEqual(username, "nrg") || !safeEqual(password, expectedPassword)) {
      return unauthorized();
    }

    const response = await env.ASSETS.fetch(request);
    const headers = new Headers(response.headers);
    headers.set("Cache-Control", "no-store");
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers
    });
  }
};
