// server.js
const path = require("path");
const express = require("express");
const http = require("http");
const { Server } = require("socket.io");
const bcrypt = require("bcryptjs");
const db = require("./db");

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: "*" } });

app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

function nowISO() {
  return new Date().toISOString();
}

// ----- API: регистрация -----
app.post("/api/register", (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: "username/password required" });

  const u = String(username).trim();
  if (u.length < 3 || u.length > 20) return res.status(400).json({ error: "username 3..20 chars" });
  if (!/^[a-zA-Z0-9_]+$/.test(u)) return res.status(400).json({ error: "only letters/digits/_ allowed" });
  if (String(password).length < 4) return res.status(400).json({ error: "password too short" });

  const passhash = bcrypt.hashSync(String(password), 10);

  try {
    const stmt = db.prepare("INSERT INTO users (username, passhash, created_at) VALUES (?, ?, ?)");
    const info = stmt.run(u, passhash, nowISO());
    return res.json({ ok: true, user: { id: info.lastInsertRowid, username: u } });
  } catch (e) {
    if (String(e).includes("UNIQUE")) return res.status(409).json({ error: "username already exists" });
    return res.status(500).json({ error: "server error" });
  }
});

// ----- API: вход -----
app.post("/api/login", (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: "username/password required" });

  const u = String(username).trim();
  const row = db.prepare("SELECT id, username, passhash FROM users WHERE username = ?").get(u);
  if (!row) return res.status(401).json({ error: "wrong username/password" });

  const ok = bcrypt.compareSync(String(password), row.passhash);
  if (!ok) return res.status(401).json({ error: "wrong username/password" });

  // Для локалки делаем простой "токен" = userId:username (не для продакшена!)
  const token = `${row.id}:${row.username}`;
  return res.json({ ok: true, token, user: { id: row.id, username: row.username } });
});

// ----- API: список пользователей -----
app.get("/api/users", (req, res) => {
  const rows = db.prepare("SELECT id, username FROM users ORDER BY username ASC").all();
  res.json({ ok: true, users: rows });
});

// ----- API: история сообщений (диалог) -----
app.get("/api/history", (req, res) => {
  const token = req.headers["x-auth"];
  const peerId = Number(req.query.peerId);

  if (!token || !peerId) return res.status(400).json({ error: "auth + peerId required" });

  const [myIdStr] = String(token).split(":");
  const myId = Number(myIdStr);
  if (!myId) return res.status(401).json({ error: "bad auth" });

  const rows = db.prepare(`
    SELECT m.id, m.from_user_id as fromId, m.to_user_id as toId, m.body, m.created_at as at,
           uf.username as fromName, ut.username as toName
    FROM messages m
    JOIN users uf ON uf.id = m.from_user_id
    JOIN users ut ON ut.id = m.to_user_id
    WHERE (m.from_user_id = ? AND m.to_user_id = ?)
       OR (m.from_user_id = ? AND m.to_user_id = ?)
    ORDER BY m.id ASC
    LIMIT 500
  `).all(myId, peerId, peerId, myId);

  res.json({ ok: true, messages: rows });
});

// ----- Socket auth (простая) -----
function parseToken(token) {
  if (!token) return null;
  const parts = String(token).split(":");
  if (parts.length < 2) return null;
  const id = Number(parts[0]);
  const username = parts.slice(1).join(":");
  if (!id || !username) return null;
  return { id, username };
}

const onlineByUserId = new Map(); // userId -> socketId

io.on("connection", (socket) => {
  socket.on("auth", (token) => {
    const me = parseToken(token);
    if (!me) {
      socket.emit("auth:fail");
      socket.disconnect(true);
      return;
    }

    // Проверим что юзер есть в БД
    const row = db.prepare("SELECT id, username FROM users WHERE id = ? AND username = ?").get(me.id, me.username);
    if (!row) {
      socket.emit("auth:fail");
      socket.disconnect(true);
      return;
    }

    socket.data.user = row;

    // один юзер = один активный сокет (если перезайдет — старый "погаснет" сам)
    onlineByUserId.set(row.id, socket.id);

    socket.join(`user:${row.id}`);

    io.emit("presence", getPresence());
    socket.emit("auth:ok", row);
  });

  socket.on("typing", ({ toUserId, isTyping }) => {
    const me = socket.data.user;
    if (!me) return;
    const tid = Number(toUserId);
    if (!tid) return;
    io.to(`user:${tid}`).emit("typing", { fromUserId: me.id, isTyping: !!isTyping });
  });

  socket.on("dm", ({ toUserId, body }) => {
    const me = socket.data.user;
    if (!me) return;

    const tid = Number(toUserId);
    const text = String(body || "").trim();
    if (!tid || !text) return;
    if (text.length > 2000) return;

    const at = nowISO();

    db.prepare(
      "INSERT INTO messages (from_user_id, to_user_id, body, created_at) VALUES (?, ?, ?, ?)"
    ).run(me.id, tid, text, at);

    const payload = {
      fromId: me.id,
      toId: tid,
      body: text,
      at,
      fromName: me.username
    };

    io.to(`user:${me.id}`).emit("dm", payload);
    io.to(`user:${tid}`).emit("dm", payload);
  });

  socket.on("disconnect", () => {
    const me = socket.data.user;
    if (me && onlineByUserId.get(me.id) === socket.id) {
      onlineByUserId.delete(me.id);
      io.emit("presence", getPresence());
    }
  });
});

function getPresence() {
  return Array.from(onlineByUserId.keys());
}

const PORT = process.env.PORT || 3000;
server.listen(PORT, "0.0.0.0", () => {  console.log(`✅ Local messenger running: http://localhost:${PORT}`);
  console.log(`📱 On phone (same Wi‑Fi): http://<YOUR_PC_IP>:${PORT}`);
});
