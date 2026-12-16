const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");

const PORT = Number(process.env.PORT) || 4173;
const PUBLIC_DIR = path.join(__dirname, "public");
const PACKET_TTL_MS = 5 * 60 * 1000;
const MAX_PACKETS_PER_DEVICE = 100;
const MAX_TOTAL_PACKETS = 256;
const MAX_BODY_BYTES = 256 * 1024;
const VAULT_FILES = ["users.json", "contacts.json", "messages.json", "settings.json"];
const queues = new Map();
const packetIds = new Map();

const MIME_TYPES = {
  ".css": "text/css; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8"
};

function sendJson(response, status, body) {
  response.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff"
  });
  response.end(JSON.stringify(body));
}

function readJson(request) {
  return new Promise((resolve, reject) => {
    let body = "";
    let tooLarge = false;
    request.setEncoding("utf8");
    request.on("data", (chunk) => {
      if (tooLarge) return;
      body += chunk;
      if (Buffer.byteLength(body, "utf8") > MAX_BODY_BYTES) {
        tooLarge = true;
        const error = new Error("Request body is too large");
        error.status = 413;
        reject(error);
      }

      async function readVaultFile(name, fallback) {
        try {
          return JSON.parse(await fs.promises.readFile(path.join(__dirname, name), "utf8"));
        } catch (error) {
          if (error.code === "ENOENT") return fallback;
          throw new Error(`${name} contains invalid JSON or cannot be read.`);
        }
      }

      async function readVaultBundle() {
        const [users, contacts, messages, settings] = await Promise.all([
          readVaultFile("users.json", null),
          readVaultFile("contacts.json", []),
          readVaultFile("messages.json", []),
          readVaultFile("settings.json", { updatedAt: new Date(0).toISOString() })
        ]);
        const chats = [];
        const chatsDirectory = path.join(__dirname, "chats");
        try {
          for (const filename of await fs.promises.readdir(chatsDirectory)) {
            if (!filename.toLowerCase().endsWith(".json")) continue;
            chats.push(JSON.parse(await fs.promises.readFile(path.join(chatsDirectory, filename), "utf8")));
          }
        } catch (error) {
          if (error.code !== "ENOENT") throw new Error("The chats directory contains invalid data.");
        }
        return { users, contacts, messages, settings, chats };
      }

      async function writeVaultBundle(data) {
        for (const name of VAULT_FILES) {
          await fs.promises.writeFile(
            path.join(__dirname, name),
            `${JSON.stringify(data[name], null, 2)}\n`,
            "utf8"
          );
        }
        const chatsDirectory = path.join(__dirname, "chats");
        await fs.promises.mkdir(chatsDirectory, { recursive: true });
        for (const contact of data.contacts || []) {
          if (!contact || typeof contact.deviceId !== "string" ||
              !validDeviceId(contact.deviceId)) {
            throw new Error("Cannot save a conversation with an invalid Cloudless ID.");
          }
          const messages = (data.messages || []).filter((message) =>
            message.senderId === contact.deviceId || message.recipientId === contact.deviceId);
          await fs.promises.writeFile(
            path.join(chatsDirectory, `${contact.deviceId}.json`),
            `${JSON.stringify({
              deviceId: contact.deviceId,
              contact,
              updatedAt: new Date().toISOString(),
              messages
            }, null, 2)}\n`,
            "utf8"
          );
        }
      }
    });
    request.on("end", () => {
      if (tooLarge) return;
      try {
        resolve(JSON.parse(body));
      } catch {
        reject(new Error("Request body must be valid JSON"));
      }
    });
    request.on("error", reject);
  });
}

function pruneExpired(now = Date.now()) {
  for (const [deviceId, packets] of queues) {
    const active = packets.filter((packet) => packet.expiresAt > now);
    if (active.length) queues.set(deviceId, active);
    else queues.delete(deviceId);
  }
  for (const [id, expiresAt] of packetIds) {
    if (expiresAt <= now) packetIds.delete(id);
  }
}

const expirySweep = setInterval(() => pruneExpired(), 10_000);
expirySweep.unref();

function validDeviceId(value) {
  return typeof value === "string" && /^CLD-[A-Z0-9-]{4,80}$/i.test(value);
}

function serveStatic(request, response, url) {
  let pathname;
  try {
    pathname = url.pathname === "/" ? "/index.html" : decodeURIComponent(url.pathname);
  } catch {
    response.writeHead(400);
    response.end();
    return;
  }
  const filename = path.resolve(PUBLIC_DIR, `.${pathname}`);
  if (!filename.startsWith(`${PUBLIC_DIR}${path.sep}`)) {
    response.writeHead(403);
    response.end();
    return;
  }

  fs.readFile(filename, (error, content) => {
    if (error) {
      response.writeHead(error.code === "ENOENT" ? 404 : 500);
      response.end();
      return;
    }
    response.writeHead(200, {
      "Content-Type": MIME_TYPES[path.extname(filename)] || "application/octet-stream",
      "Cache-Control": "no-store",
      "Content-Security-Policy": "default-src 'self'; connect-src 'self' https://*.supabase.co wss://*.supabase.co; img-src 'self' data:; style-src 'self' https://fonts.googleapis.com 'sha256-7WI9SPGWHcU9s2+HstLyLjvye0V/Glc+Z05vTJMavxI='; font-src 'self' https://fonts.gstatic.com; script-src 'self' https://cdn.jsdelivr.net; base-uri 'none'; frame-ancestors 'none'",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer"
    });
    response.end(content);
  });
}

const server = http.createServer(async (request, response) => {
  const url = new URL(request.url, `http://${request.headers.host || "localhost"}`);

  if (url.pathname === "/api/health" && request.method === "GET") {
    sendJson(response, 200, { status: "ok", storage: "usb-vault" });
    return;
  }

  if (url.pathname === "/api/vault" && request.method === "GET") {
    try {
      sendJson(response, 200, await readVaultBundle());
    } catch (error) {
      sendJson(response, 500, { error: error.message });
    }
    return;
  }

  if (url.pathname === "/api/vault" && request.method === "POST") {
    try {
      const data = await readJson(request);
      if (!data || !data.users || !Array.isArray(data.contacts) ||
          !Array.isArray(data.messages) || !data.settings) {
        sendJson(response, 400, { error: "Invalid vault data" });
        return;
      }
      await writeVaultBundle(data);
      sendJson(response, 200, { saved: true });
    } catch (error) {
      sendJson(response, error.status || 500, { error: error.message });
    }
    return;
  }

  if (url.pathname === "/api/reset" && request.method === "POST") {
    try {
      await writeVaultBundle({ users: null, contacts: [], messages: [], settings: { updatedAt: new Date(0).toISOString() } });
      const chatsDirectory = path.join(__dirname, "chats");
      try {
        for (const filename of await fs.promises.readdir(chatsDirectory)) {
          if (filename.toLowerCase().endsWith(".json")) {
            await fs.promises.unlink(path.join(chatsDirectory, filename));
          }
        }
      } catch (error) {
        if (error.code !== "ENOENT") throw error;
      }
      queues.clear();
      packetIds.clear();
      sendJson(response, 200, { reset: true });
    } catch (error) {
      sendJson(response, error.status || 500, { error: error.message });
    }
    return;
  }

  if (url.pathname === "/api/send" && request.method === "POST") {
    try {
      const packet = await readJson(request);
      const expectedFields = ["body", "id", "recipientId", "senderId", "timestamp"];
      if (
        !packet ||
        Object.keys(packet).sort().join(",") !== expectedFields.sort().join(",") ||
        typeof packet.id !== "string" ||
        packet.id.length > 100 ||
        !validDeviceId(packet.senderId) ||
        !validDeviceId(packet.recipientId) ||
        packet.senderId === packet.recipientId ||
        !Number.isFinite(Date.parse(packet.timestamp)) ||
        typeof packet.body !== "string" ||
        !packet.body.trim() ||
        packet.body.length > 10000 ||
        Buffer.byteLength(packet.body, "utf8") > 40000
      ) {
        sendJson(response, 400, { error: "Invalid message packet" });
        return;
      }

      const now = Date.now();
      pruneExpired(now);
      if (!packetIds.has(packet.id)) {
        const queue = queues.get(packet.recipientId) || [];
        if (queue.length >= MAX_PACKETS_PER_DEVICE) {
          sendJson(response, 429, { error: "Recipient relay queue is full" });
          return;
        }
        if (packetIds.size >= MAX_TOTAL_PACKETS) {
          sendJson(response, 429, { error: "Relay is at capacity; try again later" });
          return;
        }
        queue.push({
          id: packet.id,
          senderId: packet.senderId,
          recipientId: packet.recipientId,
          timestamp: packet.timestamp,
          body: packet.body,
          expiresAt: now + PACKET_TTL_MS
        });
        queues.set(packet.recipientId, queue);
        packetIds.set(packet.id, now + PACKET_TTL_MS);
      }
      sendJson(response, 202, { accepted: true });
    } catch (error) {
      if (!response.headersSent && !response.destroyed) {
        sendJson(response, error.status || 400, { error: error.message });
      }
    }
    return;
  }

  if (url.pathname === "/api/poll" && request.method === "GET") {
    const deviceId = url.searchParams.get("deviceId");
    if (!validDeviceId(deviceId)) {
      sendJson(response, 400, { error: "A valid deviceId is required" });
      return;
    }
    pruneExpired();
    const packets = queues.get(deviceId) || [];
    sendJson(response, 200, {
      packets: packets.slice(0, MAX_PACKETS_PER_DEVICE).map(({ expiresAt, ...packet }) => packet)
    });
    return;
  }

  if (url.pathname === "/api/ack" && request.method === "POST") {
    try {
      const body = await readJson(request);
      if (
        !body ||
        !validDeviceId(body.deviceId) ||
        !Array.isArray(body.ids) ||
        body.ids.length > MAX_PACKETS_PER_DEVICE ||
        body.ids.some((id) => typeof id !== "string" || id.length > 100)
      ) {
        sendJson(response, 400, { error: "Invalid packet acknowledgement" });
        return;
      }

      const queue = queues.get(body.deviceId) || [];
      const acknowledged = new Set(body.ids);
      const remaining = queue.filter((packet) => {
        if (!acknowledged.has(packet.id)) return true;
        packetIds.delete(packet.id);
        return false;
      });
      if (remaining.length) queues.set(body.deviceId, remaining);
      else queues.delete(body.deviceId);
      sendJson(response, 200, { acknowledged: body.ids.length });
    } catch (error) {
      if (!response.headersSent && !response.destroyed) {
        sendJson(response, error.status || 400, { error: error.message });
      }
    }
    return;
  }

  if (request.method === "GET" || request.method === "HEAD") {
    serveStatic(request, response, url);
    return;
  }

  sendJson(response, 405, { error: "Method not allowed" });
});

server.listen(PORT, "127.0.0.1", () => {
  process.stdout.write(`Cloudless prototype: http://127.0.0.1:${PORT}\n`);
});
