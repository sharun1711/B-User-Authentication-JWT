const express = require("express");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");
const Database = require("better-sqlite3");

const app = express();
const PORT = process.env.PORT || 3000;
const IS_PROD = process.env.NODE_ENV === "production";

// --- Config (secrets come from the environment, never from the code) ---
let JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  JWT_SECRET = crypto.randomBytes(48).toString("hex");
  console.warn("JWT_SECRET is not set: using a temporary random secret. Everyone is logged out when the server restarts. Set JWT_SECRET in your environment.");
}
const TOKEN_TTL = "1h";
const COOKIE_NAME = "token";
const BCRYPT_ROUNDS = 10;
const DUMMY_HASH = bcrypt.hashSync("not-a-real-password", BCRYPT_ROUNDS); // used to keep login timing similar for unknown emails

// --- Database ---
const DATA_DIR = path.join(__dirname, "..", "data");
fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new Database(path.join(DATA_DIR, "auth.db"));
db.pragma("foreign_keys = ON");
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL,
    email         TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    created_at    TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS notes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    text       TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
`);
const q = {
  userByEmail: db.prepare("SELECT * FROM users WHERE email = ?"),
  userById: db.prepare("SELECT id, name, email, created_at FROM users WHERE id = ?"),
  insertUser: db.prepare("INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)"),
  listNotes: db.prepare("SELECT id, text, created_at FROM notes WHERE user_id = ? ORDER BY id DESC"),
  getNote: db.prepare("SELECT id, text, created_at FROM notes WHERE id = ?"),
  insertNote: db.prepare("INSERT INTO notes (user_id, text) VALUES (?, ?)"),
  deleteNote: db.prepare("DELETE FROM notes WHERE id = ? AND user_id = ?"),
};

app.disable("x-powered-by");
app.set("trust proxy", 1); // needed on Render so secure cookies and client IPs work behind the proxy
app.use(express.json({ limit: "10kb" }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, "..", "public")));

// --- Helpers ---
function rateLimit({ windowMs, max }) {
  const hits = new Map();
  return (req, res, next) => {
    const now = Date.now();
    const recent = (hits.get(req.ip) || []).filter((t) => now - t < windowMs);
    if (recent.length >= max) return res.status(429).json({ error: "Too many attempts. Please try again later." });
    recent.push(now);
    hits.set(req.ip, recent);
    next();
  };
}
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 30 });

function setAuthCookie(res, token) {
  res.cookie(COOKIE_NAME, token, { httpOnly: true, sameSite: "strict", secure: IS_PROD, maxAge: 60 * 60 * 1000 });
}

// --- JWT middleware: protects any route it is added to ---
function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = req.cookies[COOKIE_NAME] || (header.startsWith("Bearer ") ? header.slice(7) : null);
  if (!token) return res.status(401).json({ error: "Authentication required" });
  try {
    const payload = jwt.verify(token, JWT_SECRET, { algorithms: ["HS256"] }); // checks signature + expiry
    const user = q.userById.get(Number(payload.sub));
    if (!user) return res.status(401).json({ error: "Invalid token" });
    req.user = user;
    next();
  } catch (err) {
    const msg = err.name === "TokenExpiredError" ? "Session expired. Please log in again." : "Invalid token";
    res.status(401).json({ error: msg });
  }
}

// --- Auth routes ---
app.post("/api/auth/register", authLimiter, async (req, res) => {
  const name = typeof req.body.name === "string" ? req.body.name.trim().replace(/\s+/g, " ") : "";
  const email = typeof req.body.email === "string" ? req.body.email.trim().toLowerCase() : "";
  const password = typeof req.body.password === "string" ? req.body.password : "";
  if (!name || name.length > 60) return res.status(400).json({ error: "Name is required (max 60 characters)." });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return res.status(400).json({ error: "Enter a valid email address." });
  if (password.length < 8) return res.status(400).json({ error: "Password must be at least 8 characters." });
  if (Buffer.byteLength(password) > 72) return res.status(400).json({ error: "Password must be 72 bytes or fewer." }); // bcrypt limit
  if (q.userByEmail.get(email)) return res.status(409).json({ error: "That email is already registered." });
  const hash = await bcrypt.hash(password, BCRYPT_ROUNDS); // only the hash is stored
  const info = q.insertUser.run(name, email, hash);
  res.status(201).json({ user: q.userById.get(info.lastInsertRowid) });
});

app.post("/api/auth/login", authLimiter, async (req, res) => {
  const email = typeof req.body.email === "string" ? req.body.email.trim().toLowerCase() : "";
  const password = typeof req.body.password === "string" ? req.body.password : "";
  const user = q.userByEmail.get(email);
  const ok = await bcrypt.compare(password, user ? user.password_hash : DUMMY_HASH);
  if (!user || !ok) return res.status(401).json({ error: "Invalid email or password." }); // same message for both cases
  const token = jwt.sign({ sub: String(user.id), email: user.email }, JWT_SECRET, { algorithm: "HS256", expiresIn: TOKEN_TTL });
  setAuthCookie(res, token);
  // the token is also returned so API clients (curl/Postman) can use an Authorization: Bearer header
  res.json({ user: q.userById.get(user.id), token });
});

app.post("/api/auth/logout", (req, res) => {
  res.clearCookie(COOKIE_NAME, { httpOnly: true, sameSite: "strict", secure: IS_PROD });
  res.json({ message: "Logged out" });
});

app.get("/api/auth/me", requireAuth, (req, res) => res.json({ user: req.user }));

// --- Protected routes: each user only sees their own notes ---
app.get("/api/notes", requireAuth, (req, res) => res.json(q.listNotes.all(req.user.id)));

app.post("/api/notes", requireAuth, (req, res) => {
  const text = typeof req.body.text === "string" ? req.body.text.trim() : "";
  if (!text || text.length > 500) return res.status(400).json({ error: "Note text is required (max 500 characters)." });
  const info = q.insertNote.run(req.user.id, text);
  res.status(201).json(q.getNote.get(info.lastInsertRowid));
});

app.delete("/api/notes/:id", requireAuth, (req, res) => {
  const info = q.deleteNote.run(Number(req.params.id), req.user.id);
  if (info.changes === 0) return res.status(404).json({ error: "Note not found" });
  res.json({ deleted: Number(req.params.id) });
});

app.listen(PORT, () => console.log(`Auth app running on http://localhost:${PORT}`));
