import path from "path";

const args = process.argv.slice(2);
let port = 8080;
let cert = null;
let key = null;
let staticDir = "/tmp/bench-data";
let upstream = null;

for (let i = 0; i < args.length; i++) {
  if (args[i] === "--port") port = parseInt(args[++i], 10);
  else if (args[i] === "--cert") cert = args[++i];
  else if (args[i] === "--key") key = args[++i];
  else if (args[i] === "--static-dir") staticDir = args[++i];
  else if (args[i] === "--upstream") upstream = args[++i];
}

const chunk8k = new Uint8Array(8192).fill(65);
const sseLines = Array.from({ length: 50 }, (_, i) =>
  new TextEncoder().encode(`data: event-${String(i).padStart(2, "0")}\n\n`)
);

const serverConfig = {
  hostname: "127.0.0.1",
  port,
  reusePort: true,
  maxRequestBodySize: 64 * 1024 * 1024,
  async fetch(req, server) {
    const url = new URL(req.url);
    const p = url.pathname;

    if (p === "/health") {
      return new Response("ok\n", { headers: { "content-type": "text/plain; charset=utf-8" } });
    }
    if (p === "/json" && req.method === "POST") {
      const data = await req.json();
      return Response.json({
        ok: true,
        user: data.user,
        next_id: data.id + 1,
        tag_count: data.tags.length,
        doubled: data.score * 2,
      });
    }
    if (p.startsWith("/static/")) {
      const name = path.basename(p);
      return new Response(Bun.file(path.join(staticDir, name)));
    }
    if (p === "/stream") {
      let n = 0;
      const stream = new ReadableStream({
        pull(controller) {
          if (n >= 16) controller.close();
          else {
            n++;
            controller.enqueue(chunk8k);
          }
        },
      });
      return new Response(stream, { headers: { "content-type": "application/octet-stream" } });
    }
    if (p === "/sse") {
      let i = 0;
      const stream = new ReadableStream({
        pull(controller) {
          if (i >= 50) controller.close();
          else controller.enqueue(sseLines[i++]);
        },
      });
      return new Response(stream, {
        headers: {
          "content-type": "text/event-stream; charset=utf-8",
          "cache-control": "no-cache",
        },
      });
    }
    if (p === "/upload" && req.method === "POST") {
      let total = 0n;
      let h = 0n;
      const mask = (1n << 64n) - 1n;
      if (req.body) {
        for await (const chunk of req.body) {
          total += BigInt(chunk.byteLength);
          for (let i = 0; i < chunk.byteLength; i++) {
            h = (h * 31n + BigInt(chunk[i])) & mask;
          }
        }
      }
      return new Response(`{"bytes":${total},"checksum":${h}}`, {
        headers: { "content-type": "application/json" },
      });
    }
    if (p === "/ws") {
      if (server.upgrade(req)) return undefined;
      return new Response("upgrade failed", { status: 400 });
    }
    if (upstream && p.startsWith("/proxy/")) {
      const tail = p.slice("/proxy".length) + url.search;
      const r = await fetch(`${upstream}${tail}`);
      return new Response(r.body, { status: r.status, headers: r.headers });
    }
    return new Response("Not Found", { status: 404 });
  },
  websocket: {
    message(ws, msg) {
      ws.send(msg);
    },
  },
};

if (cert && key) {
  serverConfig.tls = {
    cert: Bun.file(cert),
    key: Bun.file(key),
  };
}

Bun.serve(serverConfig);
