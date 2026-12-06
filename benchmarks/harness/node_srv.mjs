import cluster from "cluster";
import http from "http";
import https from "https";
import http2 from "http2";
import fs from "fs";
import path from "path";
import crypto from "crypto";

const args = process.argv.slice(2);
let port = 8080;
let workers = 6;
let cert = null;
let key = null;
let h2Mode = false;
let staticDir = "/tmp/bench-data";
let upstream = null;

for (let i = 0; i < args.length; i++) {
  if (args[i] === "--port") port = parseInt(args[++i], 10);
  else if (args[i] === "--workers") workers = parseInt(args[++i], 10);
  else if (args[i] === "--cert") cert = args[++i];
  else if (args[i] === "--key") key = args[++i];
  else if (args[i] === "--h2") h2Mode = true;
  else if (args[i] === "--static-dir") staticDir = args[++i];
  else if (args[i] === "--upstream") upstream = args[++i];
}

if (cluster.isPrimary) {
  for (let i = 0; i < workers; i++) cluster.fork();
  process.on("SIGTERM", () => {
    for (const id in cluster.workers) cluster.workers[id]?.kill();
    process.exit(0);
  });
} else {
  const chunk8k = Buffer.alloc(8192, 65);
  const sseLines = Array.from({ length: 50 }, (_, i) =>
    Buffer.from(`data: event-${String(i).padStart(2, "0")}\n\n`)
  );
  const agent = new http.Agent({ keepAlive: true, maxSockets: 512 });
  const upUrl = upstream ? new URL(upstream) : null;

  const handler = (req, res) => {
    const rawUrl = req.url || "/";
    const p = rawUrl.split("?")[0];

    if (p === "/health") {
      res.writeHead(200, { "content-type": "text/plain; charset=utf-8" });
      res.end("ok\n");
      return;
    }
    if (p === "/json" && req.method === "POST") {
      const bufs = [];
      req.on("data", (c) => bufs.push(c));
      req.on("end", () => {
        try {
          const data = JSON.parse(Buffer.concat(bufs).toString("utf8"));
          const body = JSON.stringify({
            ok: true,
            user: data.user,
            next_id: data.id + 1,
            tag_count: data.tags.length,
            doubled: data.score * 2,
          });
          res.writeHead(200, { "content-type": "application/json" });
          res.end(body);
        } catch {
          res.writeHead(400);
          res.end("bad json");
        }
      });
      return;
    }
    if (p.startsWith("/static/")) {
      const fp = path.join(staticDir, path.basename(p));
      const st = fs.statSync(fp);
      res.writeHead(200, {
        "content-type": "application/octet-stream",
        "content-length": st.size,
      });
      fs.createReadStream(fp).pipe(res);
      return;
    }
    if (p === "/stream") {
      res.writeHead(200, { "content-type": "application/octet-stream" });
      let i = 0;
      const writeNext = () => {
        while (i < 16) {
          i++;
          if (!res.write(chunk8k)) {
            res.once("drain", writeNext);
            return;
          }
        }
        res.end();
      };
      writeNext();
      return;
    }
    if (p === "/sse") {
      res.writeHead(200, {
        "content-type": "text/event-stream; charset=utf-8",
        "cache-control": "no-cache",
      });
      for (let i = 0; i < 50; i++) res.write(sseLines[i]);
      res.end();
      return;
    }
    if (p === "/upload" && req.method === "POST") {
      let total = 0;
      let h = 0n;
      const mask = (1n << 64n) - 1n;
      req.on("data", (c) => {
        total += c.length;
        for (let i = 0; i < c.length; i++) {
          h = (h * 31n + BigInt(c[i])) & mask;
        }
      });
      req.on("end", () => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(`{"bytes":${total},"checksum":${h}}`);
      });
      return;
    }
    if (upUrl && p.startsWith("/proxy/")) {
      const tail = rawUrl.slice("/proxy".length);
      const preq = http.request(
        {
          hostname: upUrl.hostname,
          port: upUrl.port,
          path: tail,
          method: req.method,
          agent,
        },
        (pres) => {
          res.writeHead(pres.statusCode || 502, pres.headers);
          pres.pipe(res);
        }
      );
      preq.on("error", () => {
        res.writeHead(502);
        res.end("Bad Gateway");
      });
      preq.end();
      return;
    }
    res.writeHead(404);
    res.end("Not Found");
  };

  // Minimal RFC 6455 WebSocket echo on HTTP/1.1 & HTTPS servers (zero npm deps!)
  const attachWs = (srv) => {
    srv.on("upgrade", (req, socket) => {
      const key = req.headers["sec-websocket-key"];
      if (!key) {
        socket.destroy();
        return;
      }
      const accept = crypto
        .createHash("sha1")
        .update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
        .digest("base64");
      socket.write(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
          `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
      );
      let buf = Buffer.alloc(0);
      socket.on("data", (chunk) => {
        buf = buf.length === 0 ? chunk : Buffer.concat([buf, chunk]);
        while (buf.length >= 2) {
          const op = buf[0] & 0x0f;
          const masked = (buf[1] & 0x80) !== 0;
          let len = buf[1] & 0x7f;
          let off = 2;
          if (len === 126) {
            if (buf.length < 4) return;
            len = buf.readUInt16BE(2);
            off = 4;
          } else if (len === 127) {
            if (buf.length < 10) return;
            len = Number(buf.readBigUInt64BE(2));
            off = 10;
          }
          const maskOff = off;
          if (masked) off += 4;
          if (buf.length < off + len) return;
          const payload = Buffer.allocUnsafe(len);
          if (masked) {
            for (let i = 0; i < len; i++) {
              payload[i] = buf[off + i] ^ buf[maskOff + (i & 3)];
            }
          } else {
            buf.copy(payload, 0, off, off + len);
          }
          buf = buf.subarray(off + len);
          if (op === 8) {
            socket.end();
            return;
          }
          if (op === 9) {
            const hdr = Buffer.from([0x8a, payload.length]);
            socket.write(Buffer.concat([hdr, payload]));
            continue;
          }
          if (op === 1 || op === 2) {
            let hdr;
            if (payload.length < 126) hdr = Buffer.from([0x80 | op, payload.length]);
            else {
              hdr = Buffer.alloc(4);
              hdr[0] = 0x80 | op;
              hdr[1] = 126;
              hdr.writeUInt16BE(payload.length, 2);
            }
            socket.write(Buffer.concat([hdr, payload]));
          }
        }
      });
    });
  };

  if (cert && key) {
    const tlsOpts = {
      cert: fs.readFileSync(cert),
      key: fs.readFileSync(key),
    };
    if (h2Mode) {
      const srv = http2.createSecureServer({ ...tlsOpts, allowHTTP1: true }, handler);
      srv.listen(port, "127.0.0.1");
    } else {
      const srv = https.createServer(tlsOpts, handler);
      attachWs(srv);
      srv.listen(port, "127.0.0.1");
    }
  } else {
    const srv = http.createServer(handler);
    attachWs(srv);
    srv.listen(port, "127.0.0.1");
  }
}
