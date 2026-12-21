const REPO = "xfbbb/iptv-https-direct";
const BRANCH = "main";
const CACHE_TTL_SECONDS = 300;

const ROUTES = {
  "/": {
    file: "output/live.m3u",
    contentType: "application/vnd.apple.mpegurl; charset=utf-8",
  },
  "/live.m3u": {
    file: "output/live.m3u",
    contentType: "application/vnd.apple.mpegurl; charset=utf-8",
  },
  "/live.txt": {
    file: "output/live.txt",
    contentType: "text/plain; charset=utf-8",
  },
  "/stats.json": {
    file: "output/stats.json",
    contentType: "application/json; charset=utf-8",
  },
};

function baseHeaders(contentType) {
  const headers = new Headers();
  if (contentType) {
    headers.set("Content-Type", contentType);
  }
  headers.set("Access-Control-Allow-Origin", "*");
  headers.set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS");
  headers.set("Access-Control-Allow-Headers", "*");
  headers.set(
    "Access-Control-Expose-Headers",
    "Content-Length, Content-Type, ETag, Last-Modified, X-Cache-Status, X-Upstream-Source"
  );
  headers.set("Vary", "Origin");
  return headers;
}

async function fetchFromUpstreams(file, bypassCache) {
  const upstreams = [
    {
      name: "github-raw",
      url: `https://raw.githubusercontent.com/${REPO}/${BRANCH}/${file}`,
    },
    {
      name: "jsdelivr",
      url: `https://cdn.jsdelivr.net/gh/${REPO}@${BRANCH}/${file}`,
    },
  ];

  const fetchInit = {
    headers: {
      "User-Agent": "iptv-https-direct-worker/1.0",
    },
    redirect: "follow",
    cf: bypassCache
      ? { cacheTtl: 0, cacheEverything: false }
      : { cacheTtl: CACHE_TTL_SECONDS, cacheEverything: true },
  };

  let lastError = null;
  for (const upstream of upstreams) {
    try {
      const resp = await fetch(upstream.url, fetchInit);
      if (resp.ok) {
        return { resp, source: upstream.name };
      }
      lastError = `${upstream.name}: HTTP ${resp.status}`;
    } catch (err) {
      lastError = `${upstream.name}: ${err instanceof Error ? err.message : String(err)}`;
    }
  }
  return { resp: null, source: null, error: lastError };
}

export default {
  async fetch(request, env, ctx) {
    if (request.method === "OPTIONS") {
      const headers = baseHeaders();
      headers.set("Access-Control-Max-Age", "86400");
      return new Response(null, { status: 204, headers });
    }

    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method Not Allowed", {
        status: 405,
        headers: baseHeaders("text/plain; charset=utf-8"),
      });
    }

    const url = new URL(request.url);
    const route = ROUTES[url.pathname];
    if (!route) {
      return new Response("Not Found\nAvailable paths: /, /live.m3u, /live.txt, /stats.json\n", {
        status: 404,
        headers: baseHeaders("text/plain; charset=utf-8"),
      });
    }

    const bypassCache = url.searchParams.get("refresh") === "1";
    const cache = caches.default;
    const cacheKey = new Request(`${url.origin}${url.pathname}`, { method: "GET" });

    if (!bypassCache) {
      const cached = await cache.match(cacheKey);
      if (cached) {
        const headers = new Headers(cached.headers);
        headers.set("X-Cache-Status", "HIT");
        return new Response(request.method === "HEAD" ? null : cached.body, {
          status: cached.status,
          headers,
        });
      }
    }

    const { resp, source, error } = await fetchFromUpstreams(route.file, bypassCache);
    if (!resp) {
      return new Response(`Upstream unavailable: ${error || "unknown error"}\n`, {
        status: 502,
        headers: baseHeaders("text/plain; charset=utf-8"),
      });
    }

    const body = await resp.arrayBuffer();
    const headers = baseHeaders(route.contentType);
    headers.set("Cache-Control", `public, max-age=${CACHE_TTL_SECONDS}, s-maxage=${CACHE_TTL_SECONDS}`);
    headers.set("X-Cache-Status", bypassCache ? "BYPASS" : "MISS");
    headers.set("X-Upstream-Source", source);

    const etag = resp.headers.get("ETag");
    if (etag) headers.set("ETag", etag);
    const lastModified = resp.headers.get("Last-Modified");
    if (lastModified) headers.set("Last-Modified", lastModified);

    const cacheableResp = new Response(body, { status: 200, headers });
    ctx.waitUntil(cache.put(cacheKey, cacheableResp.clone()));

    return new Response(request.method === "HEAD" ? null : body, {
      status: 200,
      headers,
    });
  },
};
