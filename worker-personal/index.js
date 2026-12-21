import { connect } from "cloudflare:sockets";

const REPO = "xfbbb/iptv-https-direct";
const BRANCH = "main";
const PLAYLIST_CACHE_TTL = 300;
const USER_AGENT =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) " +
  "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";

function corsHeaders(contentType) {
  const h = new Headers();
  if (contentType) h.set("Content-Type", contentType);
  h.set("Access-Control-Allow-Origin", "*");
  h.set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS");
  h.set("Access-Control-Allow-Headers", "*");
  h.set(
    "Access-Control-Expose-Headers",
    "Content-Length, Content-Range, Accept-Ranges, Content-Type, X-Cache-Status, X-Upstream-Source, X-Proxy-Via"
  );
  h.set("Vary", "Origin");
  return h;
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const enc = new TextEncoder();
  const ba = enc.encode(a);
  const bb = enc.encode(b);
  if (ba.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ba.length; i++) diff |= ba[i] ^ bb[i];
  return diff === 0;
}

async function importHmacKey(secret) {
  return crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
}

function toBase64Url(buf) {
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function signUrl(key, targetUrl) {
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(targetUrl));
  return toBase64Url(sig).slice(0, 22);
}

function isIpv4Literal(host) {
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host);
}

function isPrivateIpv4(host) {
  const parts = host.split(".").map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a >= 224) return true;
  return false;
}

function isSafeTargetUrl(rawUrl) {
  if (!rawUrl || rawUrl.length > 4096) return null;
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
  if (parsed.username || parsed.password) return null;

  const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
  if (!host) return null;

  if (host.startsWith("[") && host.endsWith("]")) {
    const inner = host.slice(1, -1);
    if (
      inner === "::" ||
      inner === "::1" ||
      inner.startsWith("fc") ||
      inner.startsWith("fd") ||
      inner.startsWith("fe80") ||
      inner.startsWith("::ffff:")
    ) {
      return null;
    }
    return parsed;
  }

  if (isIpv4Literal(host)) {
    return isPrivateIpv4(host) ? null : parsed;
  }

  if (
    !host.includes(".") ||
    /(?:^|\.)(?:localhost|local|localdomain|internal|intranet|lan|home|corp|arpa|onion)$/.test(host)
  ) {
    return null;
  }
  return parsed;
}

function findHeaderEnd(buf) {
  for (let i = 0; i <= buf.length - 4; i++) {
    if (buf[i] === 13 && buf[i + 1] === 10 && buf[i + 2] === 13 && buf[i + 3] === 10) {
      return i;
    }
  }
  return -1;
}

function concatBytes(a, b) {
  if (a.length === 0) return b;
  if (b.length === 0) return a;
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function createDechunkStream() {
  let buf = new Uint8Array(0);
  let state = "size";
  let remaining = 0;

  return new TransformStream({
    transform(chunk, controller) {
      buf = concatBytes(buf, chunk);
      while (true) {
        if (state === "size") {
          let crlf = -1;
          for (let i = 0; i < buf.length - 1; i++) {
            if (buf[i] === 13 && buf[i + 1] === 10) {
              crlf = i;
              break;
            }
          }
          if (crlf === -1) return;
          const line = new TextDecoder().decode(buf.subarray(0, crlf)).split(";")[0].trim();
          buf = buf.subarray(crlf + 2);
          remaining = parseInt(line, 16);
          if (!Number.isFinite(remaining) || remaining < 0) {
            controller.error(new Error("Invalid chunk size"));
            return;
          }
          if (remaining === 0) {
            state = "done";
            controller.terminate();
            return;
          }
          state = "data";
        } else if (state === "data") {
          if (buf.length === 0) return;
          const take = Math.min(buf.length, remaining);
          controller.enqueue(buf.subarray(0, take));
          buf = buf.subarray(take);
          remaining -= take;
          if (remaining === 0) state = "crlf";
        } else if (state === "crlf") {
          if (buf.length < 2) return;
          buf = buf.subarray(2);
          state = "size";
        } else {
          return;
        }
      }
    },
  });
}

async function httpFetchViaSocket(parsedUrl, extraHeaders) {
  const port = parsedUrl.port ? Number(parsedUrl.port) : parsedUrl.protocol === "https:" ? 443 : 80;
  const socket = connect(
    { hostname: parsedUrl.hostname, port },
    parsedUrl.protocol === "https:" ? { secureTransport: "on" } : { secureTransport: "off" }
  );

  const path = `${parsedUrl.pathname || "/"}${parsedUrl.search || ""}`;
  const hostHeader = parsedUrl.port ? `${parsedUrl.hostname}:${parsedUrl.port}` : parsedUrl.hostname;
  const reqLines = [
    `GET ${path} HTTP/1.1`,
    `Host: ${hostHeader}`,
    `User-Agent: ${USER_AGENT}`,
    "Accept: */*",
    "Connection: close",
  ];
  if (extraHeaders && extraHeaders.get("Range")) {
    reqLines.push(`Range: ${extraHeaders.get("Range")}`);
  }
  const reqRaw = `${reqLines.join("\r\n")}\r\n\r\n`;

  const writer = socket.writable.getWriter();
  await writer.write(new TextEncoder().encode(reqRaw));
  writer.releaseLock();

  const reader = socket.readable.getReader();
  let headerBuf = new Uint8Array(0);
  let headerEnd = -1;

  while (headerEnd === -1) {
    const { value, done } = await reader.read();
    if (done) break;
    headerBuf = concatBytes(headerBuf, value);
    headerEnd = findHeaderEnd(headerBuf);
    if (headerBuf.length > 65536) {
      reader.releaseLock();
      socket.close();
      throw new Error("Upstream HTTP headers too large");
    }
  }

  if (headerEnd === -1) {
    reader.releaseLock();
    socket.close();
    throw new Error("Incomplete HTTP response from socket");
  }

  const headerText = new TextDecoder().decode(headerBuf.subarray(0, headerEnd));
  const initialBody = headerBuf.subarray(headerEnd + 4);
  const lines = headerText.split("\r\n");
  const statusMatch = /^HTTP\/\d\.\d\s+(\d{3})/.exec(lines[0] || "");
  if (!statusMatch) {
    reader.releaseLock();
    socket.close();
    throw new Error("Malformed HTTP status line");
  }
  const status = Number(statusMatch[1]);
  const respHeaders = new Headers();
  for (let i = 1; i < lines.length; i++) {
    const idx = lines[i].indexOf(":");
    if (idx > 0) {
      respHeaders.append(lines[i].slice(0, idx).trim(), lines[i].slice(idx + 1).trim());
    }
  }

  const contentLengthHeader = respHeaders.get("Content-Length");
  const expectedLength = contentLengthHeader ? Number(contentLengthHeader) : null;
  let sentBytes = 0;

  const rawStream = new ReadableStream({
    start(controller) {
      if (initialBody.length > 0) {
        const chunk =
          expectedLength !== null && initialBody.length > expectedLength
            ? initialBody.subarray(0, expectedLength)
            : initialBody;
        controller.enqueue(chunk);
        sentBytes += chunk.length;
        if (expectedLength !== null && sentBytes >= expectedLength) {
          controller.close();
          try {
            reader.releaseLock();
            socket.close();
          } catch {}
        }
      }
    },
    async pull(controller) {
      try {
        if (expectedLength !== null && sentBytes >= expectedLength) {
          controller.close();
          reader.releaseLock();
          socket.close();
          return;
        }
        const { value, done } = await reader.read();
        if (done) {
          controller.close();
          reader.releaseLock();
          socket.close();
          return;
        }
        let chunk = value;
        if (expectedLength !== null && sentBytes + chunk.length > expectedLength) {
          chunk = chunk.subarray(0, expectedLength - sentBytes);
        }
        controller.enqueue(chunk);
        sentBytes += chunk.length;
        if (expectedLength !== null && sentBytes >= expectedLength) {
          controller.close();
          reader.releaseLock();
          socket.close();
        }
      } catch (err) {
        controller.error(err);
        try {
          reader.releaseLock();
          socket.close();
        } catch {}
      }
    },
    cancel() {
      try {
        reader.cancel();
        socket.close();
      } catch {}
    },
  });

  const isChunked = (respHeaders.get("Transfer-Encoding") || "").toLowerCase().includes("chunked");
  const bodyStream = isChunked ? rawStream.pipeThrough(createDechunkStream()) : rawStream;
  if (isChunked) respHeaders.delete("Transfer-Encoding");

  return new Response(bodyStream, { status, headers: respHeaders });
}

async function fetchSafe(rawUrl, clientRange) {
  let currentUrl = rawUrl;
  let via = "fetch";

  for (let hop = 0; hop < 6; hop++) {
    const parsed = isSafeTargetUrl(currentUrl);
    if (!parsed) {
      throw new Error("Blocked unsafe target URL");
    }

    const reqHeaders = new Headers({
      "User-Agent": USER_AGENT,
      Accept: "*/*",
    });
    if (clientRange) reqHeaders.set("Range", clientRange);

    const isDirectIp = isIpv4Literal(parsed.hostname) || parsed.hostname.startsWith("[");
    const nonStdPort = parsed.port && parsed.port !== "80" && parsed.port !== "443";

    let resp;
    if (isDirectIp || nonStdPort) {
      via = "socket";
      resp = await httpFetchViaSocket(parsed, reqHeaders);
    } else {
      try {
        via = "fetch";
        resp = await fetch(parsed.href, {
          method: "GET",
          headers: reqHeaders,
          redirect: "manual",
        });
      } catch (err) {
        via = "socket-fallback";
        resp = await httpFetchViaSocket(parsed, reqHeaders);
      }
    }

    if (resp.status >= 300 && resp.status < 400) {
      const loc = resp.headers.get("Location");
      try {
        await resp.body?.cancel();
      } catch {}
      if (!loc) return { resp, finalUrl: parsed.href, via };
      currentUrl = new URL(loc, parsed.href).href;
      continue;
    }

    return { resp, finalUrl: parsed.href, via };
  }

  throw new Error("Too many redirects");
}

async function fetchRepoFile(file, bypassCache) {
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
  const init = {
    headers: { "User-Agent": "iptv-personal-proxy/1.0" },
    redirect: "follow",
    cf: bypassCache
      ? { cacheTtl: 0, cacheEverything: false }
      : { cacheTtl: PLAYLIST_CACHE_TTL, cacheEverything: true },
  };
  let lastErr = null;
  for (const up of upstreams) {
    try {
      const resp = await fetch(up.url, init);
      if (resp.ok) return { resp, source: up.name };
      lastErr = `${up.name}: HTTP ${resp.status}`;
    } catch (err) {
      lastErr = `${up.name}: ${err instanceof Error ? err.message : String(err)}`;
    }
  }
  return { resp: null, source: null, error: lastErr };
}

async function wrapProxyUrl(origin, hmacKey, targetUrl) {
  const sig = await signUrl(hmacKey, targetUrl);
  return `${origin}/p?u=${encodeURIComponent(targetUrl)}&s=${sig}`;
}

async function rewriteHlsPlaylist(text, baseUrl, origin, hmacKey) {
  const lines = text.split(/\r?\n/);
  const out = [];

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) {
      out.push(line);
      continue;
    }
    if (trimmed.startsWith("#")) {
      if (trimmed.includes('URI="')) {
        const matches = [...trimmed.matchAll(/URI="([^"]+)"/g)];
        let updated = trimmed;
        for (const m of matches) {
          try {
            const abs = new URL(m[1], baseUrl).href;
            if (isSafeTargetUrl(abs)) {
              const proxied = await wrapProxyUrl(origin, hmacKey, abs);
              updated = updated.replace(`URI="${m[1]}"`, `URI="${proxied}"`);
            }
          } catch {}
        }
        out.push(updated);
      } else {
        out.push(line);
      }
      continue;
    }

    try {
      const abs = new URL(trimmed, baseUrl).href;
      if (isSafeTargetUrl(abs)) {
        out.push(await wrapProxyUrl(origin, hmacKey, abs));
      } else {
        out.push(line);
      }
    } catch {
      out.push(line);
    }
  }

  return out.join("\n");
}

async function rewriteSubscriptionM3u(text, origin, hmacKey, mode) {
  const lines = text.split(/\r?\n/);
  const out = [];
  let nextNeedsProxy = false;

  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.startsWith("#EXTINF")) {
      nextNeedsProxy = /x-proxy="1"/i.test(trimmed);
      // Clean helper attribute before serving to players
      out.push(line.replace(/\s+x-proxy="[01]"/gi, ""));
      continue;
    }
    if (!trimmed || trimmed.startsWith("#")) {
      out.push(line);
      continue;
    }
    if (/^https?:\/\//i.test(trimmed)) {
      const isHttp = trimmed.toLowerCase().startsWith("http://");
      const shouldProxy = mode === "all" || (mode !== "direct" && (nextNeedsProxy || isHttp));
      nextNeedsProxy = false;
      if (shouldProxy && isSafeTargetUrl(trimmed)) {
        out.push(await wrapProxyUrl(origin, hmacKey, trimmed));
      } else {
        out.push(trimmed);
      }
      continue;
    }
    nextNeedsProxy = false;
    out.push(line);
  }
  return out.join("\n");
}

async function rewriteSubscriptionTxt(text, origin, hmacKey, mode) {
  const lines = text.split(/\r?\n/);
  const out = [];
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.includes("#genre#") || !trimmed.includes(",")) {
      out.push(line);
      continue;
    }
    const idx = trimmed.indexOf(",");
    const name = trimmed.slice(0, idx);
    let urlPart = trimmed.slice(idx + 1).trim();
    const needsProxy = /\$proxy$/i.test(urlPart);
    if (needsProxy) urlPart = urlPart.replace(/\$proxy$/i, "");
    const isHttp = urlPart.toLowerCase().startsWith("http://");
    const shouldProxy = mode === "all" || (mode !== "direct" && (needsProxy || isHttp));
    if (shouldProxy && isSafeTargetUrl(urlPart)) {
      out.push(`${name},${await wrapProxyUrl(origin, hmacKey, urlPart)}`);
    } else {
      out.push(`${name},${urlPart}`);
    }
  }
  return out.join("\n");
}

export default {
  async fetch(request, env, ctx) {
    if (request.method === "OPTIONS") {
      const h = corsHeaders();
      h.set("Access-Control-Max-Age", "86400");
      return new Response(null, { status: 204, headers: h });
    }

    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method Not Allowed", {
        status: 405,
        headers: corsHeaders("text/plain; charset=utf-8"),
      });
    }

    const accessToken = env.ACCESS_TOKEN || "";
    const signingSecret = env.SIGNING_SECRET || "";
    if (!accessToken || !signingSecret) {
      return new Response("Worker secrets not configured", {
        status: 500,
        headers: corsHeaders("text/plain; charset=utf-8"),
      });
    }

    const url = new URL(request.url);
    const hmacKey = await importHmacKey(signingSecret);

    // 1. Signed HLS proxy endpoint: /p?u=<encoded>&s=<hmac>
    if (url.pathname === "/p") {
      const target = url.searchParams.get("u") || "";
      const sig = url.searchParams.get("s") || "";
      if (!target || !sig) {
        return new Response("Forbidden", {
          status: 403,
          headers: corsHeaders("text/plain; charset=utf-8"),
        });
      }
      const expected = await signUrl(hmacKey, target);
      if (!timingSafeEqual(sig, expected)) {
        return new Response("Invalid signature", {
          status: 403,
          headers: corsHeaders("text/plain; charset=utf-8"),
        });
      }
      if (!isSafeTargetUrl(target)) {
        return new Response("Blocked target", {
          status: 403,
          headers: corsHeaders("text/plain; charset=utf-8"),
        });
      }

      try {
        const { resp, finalUrl, via } = await fetchSafe(target, request.headers.get("Range"));
        const upstreamCt = (resp.headers.get("Content-Type") || "").toLowerCase();
        const looksLikeM3u8 =
          upstreamCt.includes("mpegurl") ||
          upstreamCt.includes("m3u") ||
          /\.m3u8?(?:$|\?)/i.test(finalUrl);

        if (resp.ok && looksLikeM3u8) {
          const text = await resp.text();
          if (text.includes("#EXTM3U") || text.includes("#EXT-X-")) {
            const rewritten = await rewriteHlsPlaylist(text, finalUrl, url.origin, hmacKey);
            const h = corsHeaders("application/vnd.apple.mpegurl; charset=utf-8");
            h.set("Cache-Control", "no-store");
            h.set("X-Proxy-Via", via);
            return new Response(request.method === "HEAD" ? null : rewritten, {
              status: 200,
              headers: h,
            });
          }
          const h = corsHeaders(resp.headers.get("Content-Type") || "application/octet-stream");
          h.set("Cache-Control", "no-store");
          h.set("X-Proxy-Via", via);
          return new Response(request.method === "HEAD" ? null : text, {
            status: resp.status,
            headers: h,
          });
        }

        // Stream media segment directly without buffering
        const h = corsHeaders(resp.headers.get("Content-Type") || "video/mp2t");
        for (const k of ["Content-Length", "Content-Range", "Accept-Ranges"]) {
          const val = resp.headers.get(k);
          if (val) h.set(k, val);
        }
        h.set("Cache-Control", "no-store");
        h.set("X-Proxy-Via", via);
        return new Response(request.method === "HEAD" ? null : resp.body, {
          status: resp.status,
          headers: h,
        });
      } catch (err) {
        return new Response(`Proxy error: ${err instanceof Error ? err.message : String(err)}\n`, {
          status: 502,
          headers: corsHeaders("text/plain; charset=utf-8"),
        });
      }
    }

    // 2. Authenticated personal subscription routes: /<ACCESS_TOKEN>/...
    const prefix = `/${accessToken}`;
    if (url.pathname !== prefix && !url.pathname.startsWith(`${prefix}/`)) {
      return new Response("Not Found", {
        status: 404,
        headers: corsHeaders("text/plain; charset=utf-8"),
      });
    }

    const subPath = url.pathname.slice(prefix.length) || "/";
    const bypassCache = url.searchParams.get("refresh") === "1";
    const mode = (url.searchParams.get("mode") || "smart").toLowerCase();

    // Diagnostic check endpoint: /<ACCESS_TOKEN>/check?u=<url>
    if (subPath === "/check") {
      const target = url.searchParams.get("u") || "";
      if (!isSafeTargetUrl(target)) {
        return new Response(JSON.stringify({ ok: false, error: "invalid_url" }), {
          status: 400,
          headers: corsHeaders("application/json; charset=utf-8"),
        });
      }
      try {
        const { resp, finalUrl, via } = await fetchSafe(target, null);
        const body = await resp.text();
        return new Response(
          JSON.stringify(
            {
              ok: resp.ok,
              status: resp.status,
              via,
              finalUrl,
              contentType: resp.headers.get("Content-Type"),
              sample: body.slice(0, 260),
            },
            null,
            2
          ),
          { status: 200, headers: corsHeaders("application/json; charset=utf-8") }
        );
      } catch (err) {
        return new Response(
          JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }),
          { status: 502, headers: corsHeaders("application/json; charset=utf-8") }
        );
      }
    }

    if (subPath === "/stats.json") {
      const { resp, source, error } = await fetchRepoFile("output/stats.json", bypassCache);
      if (!resp) {
        return new Response(`Upstream error: ${error}\n`, {
          status: 502,
          headers: corsHeaders("text/plain; charset=utf-8"),
        });
      }
      const h = corsHeaders("application/json; charset=utf-8");
      h.set("Cache-Control", `public, max-age=${PLAYLIST_CACHE_TTL}`);
      h.set("X-Upstream-Source", source);
      return new Response(request.method === "HEAD" ? null : await resp.arrayBuffer(), {
        status: 200,
        headers: h,
      });
    }

    if (subPath === "/" || subPath === "/live.m3u" || subPath === "/live.txt") {
      const isTxt = subPath === "/live.txt";
      const preferredFile =
        mode === "direct"
          ? isTxt
            ? "output/live.txt"
            : "output/live.m3u"
          : isTxt
            ? "output/live_proxy.txt"
            : "output/live_proxy.m3u";
      const fallbackFile = isTxt ? "output/live.txt" : "output/live.m3u";

      let fetched = await fetchRepoFile(preferredFile, bypassCache);
      let usedFile = preferredFile;
      if (!fetched.resp && preferredFile !== fallbackFile) {
        fetched = await fetchRepoFile(fallbackFile, bypassCache);
        usedFile = fallbackFile;
      }
      if (!fetched.resp) {
        return new Response(`Upstream error: ${fetched.error}\n`, {
          status: 502,
          headers: corsHeaders("text/plain; charset=utf-8"),
        });
      }

      const rawText = await fetched.resp.text();
      const rewritten = isTxt
        ? await rewriteSubscriptionTxt(rawText, url.origin, hmacKey, mode)
        : await rewriteSubscriptionM3u(rawText, url.origin, hmacKey, mode);

      const h = corsHeaders(
        isTxt ? "text/plain; charset=utf-8" : "application/vnd.apple.mpegurl; charset=utf-8"
      );
      h.set("Cache-Control", `private, max-age=${PLAYLIST_CACHE_TTL}`);
      h.set("X-Upstream-Source", `${fetched.source}:${usedFile}`);
      return new Response(request.method === "HEAD" ? null : rewritten, {
        status: 200,
        headers: h,
      });
    }

    return new Response("Not Found", {
      status: 404,
      headers: corsHeaders("text/plain; charset=utf-8"),
    });
  },
};
