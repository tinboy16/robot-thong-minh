const express = require("express");
const http = require("http");
const { Server } = require("socket.io");
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");
const rateLimit = require("express-rate-limit");
const path = require("path");
const crypto = require("crypto");

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  pingTimeout: 20000,
  pingInterval: 10000
});

// --- CẤU HÌNH BẢO MẬT ---
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString("hex");
const INVITE_CODE = process.env.INVITE_CODE || "GIAOVIEN2026";
const ADMIN_USER = process.env.ADMIN_USER || "admin";
const ADMIN_PASS = process.env.ADMIN_PASS || "Admin@123456";

if (!process.env.JWT_SECRET) {
  console.warn("[CẢNH BÁO] Chưa đặt biến môi trường JWT_SECRET. Phiên đăng nhập sẽ reset khi khởi động lại server.");
}

// Bắt buộc khi chạy sau Nginx / Cloudflare / Tunnel để rate-limit nhận đúng IP thật
app.set("trust proxy", 1);

// Security Headers cơ bản
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "SAMEORIGIN");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.removeHeader("X-Powered-By");
  next();
});

app.use(express.json({ limit: "100kb" }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, "public"), { maxAge: "1h" }));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { ok: false, message: "Thao tác quá nhiều lần. Vui lòng thử lại sau 15 phút." }
});

function isHttps(req) {
  return req.secure || req.headers["x-forwarded-proto"] === "https";
}

// --- 4 THẺ MẶC ĐỊNH ---
const DEFAULT_CARDS = [
  { code: "C1", condition: "Đất: KHÔ\nTrời: NẮNG", optionA: "TƯỚI", optionB: "KHÔNG TƯỚI", answer: "TƯỚI", why: "Đất khô và trời không mưa nên robot cần tưới cây." },
  { code: "C2", condition: "Đất: KHÔ\nTrời: NHIỀU MÂY", optionA: "TƯỚI", optionB: "KHÔNG TƯỚI", answer: "TƯỚI", why: "Đất khô, trời nhiều mây nhưng không mưa nên vẫn cần tưới." },
  { code: "C3", condition: "Đất: KHÔ\nTrời: MƯA", optionA: "TƯỚI", optionB: "KHÔNG TƯỚI", answer: "KHÔNG TƯỚI", why: "Trời mưa nên không cần tưới thêm nước." },
  { code: "C4", condition: "Đất: ẨM\nTrời: NẮNG", optionA: "TƯỚI", optionB: "KHÔNG TƯỚI", answer: "KHÔNG TƯỚI", why: "Đất đang ẩm nên chưa cần tưới." }
];

// --- KHỞI TẠO DATABASE SQLITE ---
const db = new Database(process.env.DB_PATH || "robot_lop5.db");
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    full_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'teacher',
    created_at DATETIME DEFAULT (datetime('now', 'localtime'))
  );

  CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    teacher_id INTEGER NOT NULL,
    room_code TEXT UNIQUE NOT NULL,
    class_name TEXT DEFAULT 'Lớp 5',
    max_students INTEGER DEFAULT 35,
    group_count INTEGER DEFAULT 6,
    cards_json TEXT,
    revealed_cards_json TEXT DEFAULT '[]',
    created_at DATETIME DEFAULT (datetime('now', 'localtime')),
    FOREIGN KEY(teacher_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS students (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    group_idx INTEGER,
    score INTEGER DEFAULT 0,
    token TEXT,
    joined_at DATETIME DEFAULT (datetime('now', 'localtime')),
    FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE,
    UNIQUE(session_id, name)
  );

  CREATE TABLE IF NOT EXISTS answers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL,
    student_id INTEGER NOT NULL,
    student_name TEXT NOT NULL,
    group_idx INTEGER,
    card_idx INTEGER NOT NULL,
    card_code TEXT NOT NULL,
    answer TEXT NOT NULL,
    is_correct INTEGER NOT NULL,
    scored INTEGER NOT NULL DEFAULT 0,
    explain TEXT,
    answered_at DATETIME DEFAULT (datetime('now', 'localtime')),
    FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
  );
`);

// Migration tự động cho DB cũ
const sessionCols = db.prepare("PRAGMA table_info(sessions)").all().map(c => c.name);
if (!sessionCols.includes("cards_json")) db.exec("ALTER TABLE sessions ADD COLUMN cards_json TEXT");
if (!sessionCols.includes("revealed_cards_json")) db.exec("ALTER TABLE sessions ADD COLUMN revealed_cards_json TEXT DEFAULT '[]'");

const studentCols = db.prepare("PRAGMA table_info(students)").all().map(c => c.name);
if (!studentCols.includes("token")) db.exec("ALTER TABLE students ADD COLUMN token TEXT");

const answerCols = db.prepare("PRAGMA table_info(answers)").all().map(c => c.name);
if (!answerCols.includes("scored")) db.exec("ALTER TABLE answers ADD COLUMN scored INTEGER NOT NULL DEFAULT 1");

const existingAdmin = db.prepare("SELECT id FROM users WHERE username = ?").get(ADMIN_USER);
if (!existingAdmin) {
  const hash = bcrypt.hashSync(ADMIN_PASS, 10);
  db.prepare("INSERT INTO users (username, full_name, password_hash, role) VALUES (?, ?, ?, 'admin')").run(ADMIN_USER, "Quản trị viên", hash);
  console.log(`[INIT] Đã tạo tài khoản Admin mặc định: ${ADMIN_USER}`);
}

// --- HÀM XÁC THỰC JWT ---
function signToken(user) {
  return jwt.sign({ id: user.id, username: user.username, full_name: user.full_name, role: user.role }, JWT_SECRET, { expiresIn: "7d" });
}

function parseCookies(cookieHeader = "") {
  const list = {};
  cookieHeader.split(";").forEach(c => {
    const [k, ...v] = c.split("=");
    if (k) list[k.trim()] = decodeURIComponent(v.join("=").trim());
  });
  return list;
}

function verifyToken(token) {
  if (!token) return null;
  try { return jwt.verify(token, JWT_SECRET); } catch { return null; }
}

function setAuthCookie(req, res, user) {
  res.cookie("auth_token", signToken(user), {
    httpOnly: true,
    sameSite: "lax",
    secure: isHttps(req),
    maxAge: 7 * 24 * 3600 * 1000
  });
}

function requireAuth(req, res, next) {
  const user = verifyToken(req.cookies.auth_token);
  if (!user) return res.status(401).json({ ok: false, message: "Vui lòng đăng nhập." });
  req.user = user;
  next();
}

// --- API AUTH ---
app.post("/api/auth/register", authLimiter, (req, res) => {
  const { username, full_name, password, invite_code } = req.body || {};
  const cleanUser = String(username || "").trim().toLowerCase();
  const cleanName = String(full_name || "").trim().slice(0, 60);

  if (invite_code !== INVITE_CODE) return res.status(403).json({ ok: false, message: "Mã mời giáo viên không chính xác." });
  if (!/^[a-z0-9_]{4,24}$/.test(cleanUser)) return res.status(400).json({ ok: false, message: "Tên đăng nhập 4–24 ký tự (chữ thường, số, dấu _)." });
  if (!cleanName || String(password || "").length < 6) return res.status(400).json({ ok: false, message: "Vui lòng nhập họ tên và mật khẩu từ 6 ký tự trở lên." });

  const existed = db.prepare("SELECT id FROM users WHERE username = ?").get(cleanUser);
  if (existed) return res.status(409).json({ ok: false, message: "Tên đăng nhập này đã tồn tại." });

  const hash = bcrypt.hashSync(password, 10);
  const info = db.prepare("INSERT INTO users (username, full_name, password_hash, role) VALUES (?, ?, ?, 'teacher')").run(cleanUser, cleanName, hash);
  const user = { id: info.lastInsertRowid, username: cleanUser, full_name: cleanName, role: "teacher" };

  setAuthCookie(req, res, user);
  res.json({ ok: true, user });
});

app.post("/api/auth/login", authLimiter, (req, res) => {
  const { username, password } = req.body || {};
  const cleanUser = String(username || "").trim().toLowerCase();
  const user = db.prepare("SELECT * FROM users WHERE username = ?").get(cleanUser);

  if (!user || !bcrypt.compareSync(String(password || ""), user.password_hash)) {
    return res.status(401).json({ ok: false, message: "Sai tên đăng nhập hoặc mật khẩu." });
  }

  const payload = { id: user.id, username: user.username, full_name: user.full_name, role: user.role };
  setAuthCookie(req, res, payload);
  res.json({ ok: true, user: payload });
});

app.post("/api/auth/logout", (req, res) => {
  res.clearCookie("auth_token");
  res.json({ ok: true });
});

app.get("/api/auth/me", (req, res) => {
  const user = verifyToken(req.cookies.auth_token);
  res.json({ ok: !!user, user });
});

// --- API LỊCH SỬ ---
app.get("/api/history/sessions", requireAuth, (req, res) => {
  const isAdmin = req.user.role === "admin";
  const sql = `
    SELECT s.*, u.full_name as teacher_name,
      (SELECT COUNT(*) FROM students st WHERE st.session_id = s.id) as student_count,
      (SELECT COUNT(*) FROM answers a WHERE a.session_id = s.id) as answer_count
    FROM sessions s
    JOIN users u ON u.id = s.teacher_id
    ${isAdmin ? "" : "WHERE s.teacher_id = ?"}
    ORDER BY s.id DESC
  `;
  const sessions = isAdmin ? db.prepare(sql).all() : db.prepare(sql).all(req.user.id);
  res.json({ ok: true, sessions });
});

app.get("/api/history/sessions/:id", requireAuth, (req, res) => {
  const session = db.prepare("SELECT s.*, u.full_name as teacher_name FROM sessions s JOIN users u ON u.id = s.teacher_id WHERE s.id = ?").get(req.params.id);
  if (!session) return res.status(404).json({ ok: false, message: "Không tìm thấy tiết học." });
  if (req.user.role !== "admin" && session.teacher_id !== req.user.id) {
    return res.status(403).json({ ok: false, message: "Bạn không có quyền xem tiết học này." });
  }
  const students = db.prepare("SELECT id, name, group_idx, score, joined_at FROM students WHERE session_id = ? ORDER BY group_idx ASC, score DESC").all(session.id);
  const answers = db.prepare("SELECT * FROM answers WHERE session_id = ? ORDER BY card_idx ASC, id ASC").all(session.id);
  res.json({ ok: true, session, students, answers });
});

app.delete("/api/history/sessions/:id", requireAuth, (req, res) => {
  const session = db.prepare("SELECT teacher_id, room_code FROM sessions WHERE id = ?").get(req.params.id);
  if (!session) return res.status(404).json({ ok: false });
  if (req.user.role !== "admin" && session.teacher_id !== req.user.id) {
    return res.status(403).json({ ok: false, message: "Không có quyền xóa." });
  }
  activeRooms.delete(session.room_code);
  db.prepare("DELETE FROM sessions WHERE id = ?").run(req.params.id);
  res.json({ ok: true });
});

// --- QUẢN LÝ PHÒNG & DỌN RAM TỰ ĐỘNG ---
const activeRooms = new Map();

// Dọn các phòng không hoạt động quá 6 tiếng khỏi RAM (vẫn còn nguyên trong SQLite)
setInterval(() => {
  const now = Date.now();
  for (const [code, room] of activeRooms.entries()) {
    if (now - room.lastActivity > 6 * 3600 * 1000) {
      activeRooms.delete(code);
    }
  }
}, 30 * 60 * 1000);

function randomCode() {
  return "ROBOT-" + Math.floor(100000 + Math.random() * 900000);
}

function saveRoomMeta(room) {
  db.prepare("UPDATE sessions SET cards_json = ?, revealed_cards_json = ? WHERE id = ?")
    .run(JSON.stringify(room.cards), JSON.stringify([...room.revealedCards]), room.sessionId);
}

function recalculateScores(sessionId) {
  db.transaction(() => {
    db.prepare("UPDATE students SET score = 0 WHERE session_id = ?").run(sessionId);
    const correctRows = db.prepare("SELECT student_id, COUNT(*) as cnt FROM answers WHERE session_id = ? AND scored = 1 AND is_correct = 1 GROUP BY student_id").all(sessionId);
    const upd = db.prepare("UPDATE students SET score = ? WHERE id = ?");
    for (const r of correctRows) upd.run(r.cnt * 10, r.student_id);
  })();
}

function getRoomState(roomCode, isTeacher = false) {
  const room = activeRooms.get(roomCode);
  if (!room) return null;

  const students = db.prepare("SELECT id, name, group_idx as `group`, score FROM students WHERE session_id = ? ORDER BY id ASC").all(room.sessionId);
  const rawAnswers = db.prepare("SELECT student_id, student_name as name, group_idx as `group`, card_idx, card_code, answer, is_correct as correct, scored, explain FROM answers WHERE session_id = ? ORDER BY id DESC").all(room.sessionId);

  const revealedList = [...room.revealedCards];
  const isCurrentRevealed = room.revealedCards.has(room.activeCard);

  const scores = Array(room.groupCount).fill(0);
  students.forEach(s => {
    if (s.group !== null && s.group < room.groupCount) scores[s.group] += s.score;
  });

  const cards = room.cards.map((c, idx) => {
    if (isTeacher || room.revealedCards.has(idx)) return c;
    return { code: c.code, condition: c.condition, optionA: c.optionA, optionB: c.optionB };
  });

  const answers = rawAnswers.map(a => {
    if (room.revealedCards.has(a.card_idx)) return a;
    return { ...a, correct: null };
  });

  return {
    roomCode,
    sessionId: room.sessionId,
    className: room.className,
    maxStudents: room.maxStudents,
    groupCount: room.groupCount,
    cards,
    activeCard: room.activeCard,
    revealed: isCurrentRevealed,
    revealedCards: revealedList,
    students: students.map(s => ({ ...s, online: room.onlineMap.has(s.id) })),
    answers,
    scores
  };
}

function broadcastRoom(roomCode) {
  const room = activeRooms.get(roomCode);
  if (room) room.lastActivity = Date.now();
  const teacherState = getRoomState(roomCode, true);
  const studentState = getRoomState(roomCode, false);
  if (teacherState) io.to(roomCode + ":teacher").emit("room:update", teacherState);
  if (studentState) io.to(roomCode + ":student").emit("room:update", studentState);
}

// Chống spam sự kiện trên từng socket
function throttleSocket(socket) {
  const now = Date.now();
  if (socket._lastMsg && now - socket._lastMsg < 150) return false;
  socket._lastMsg = now;
  return true;
}

io.use((socket, next) => {
  const cookies = parseCookies(socket.handshake.headers.cookie);
  socket.user = verifyToken(cookies.auth_token);
  next();
});

function isRoomOwner(socket, room) {
  if (!socket.user || !room) return false;
  return socket.user.role === "admin" || room.teacherId === socket.user.id;
}

io.on("connection", (socket) => {
  socket.on("teacher:create", ({ className = "Lớp 5", maxStudents = 35, groupCount = 6 } = {}, cb) => {
    if (!socket.user) return cb?.({ ok: false, message: "Phiên đăng nhập hết hạn. Vui lòng đăng nhập lại." });

    const cleanClass = String(className || "Lớp 5").trim().slice(0, 40) || "Lớp 5";
    const safeMax = Math.max(1, Math.min(500, Number(maxStudents) || 35));
    const safeGroups = Math.max(1, Math.min(20, Number(groupCount) || 6));

    let code = randomCode();
    while (activeRooms.has(code)) code = randomCode();

    const initialCards = JSON.parse(JSON.stringify(DEFAULT_CARDS));
    const info = db.prepare(`
      INSERT INTO sessions (teacher_id, room_code, class_name, max_students, group_count, cards_json, revealed_cards_json)
      VALUES (?, ?, ?, ?, ?, ?, '[]')
    `).run(socket.user.id, code, cleanClass, safeMax, safeGroups, JSON.stringify(initialCards));

    activeRooms.set(code, {
      sessionId: info.lastInsertRowid,
      teacherId: socket.user.id,
      className: cleanClass,
      maxStudents: safeMax,
      groupCount: safeGroups,
      cards: initialCards,
      activeCard: 0,
      revealedCards: new Set(),
      onlineMap: new Map(), // studentId -> socketId
      lastActivity: Date.now()
    });

    socket.join(code + ":teacher");
    socket.data = { role: "teacher", roomCode: code };
    cb?.({ ok: true, state: getRoomState(code, true) });
  });

  socket.on("teacher:resume", ({ roomCode }, cb) => {
    if (!socket.user) return cb?.({ ok: false, message: "Vui lòng đăng nhập." });
    const code = String(roomCode || "").trim().toUpperCase();
    let room = activeRooms.get(code);

    if (!room) {
      const dbSession = db.prepare("SELECT * FROM sessions WHERE room_code = ?").get(code);
      if (!dbSession) return cb?.({ ok: false, message: "Không tìm thấy mã phòng này." });
      if (socket.user.role !== "admin" && dbSession.teacher_id !== socket.user.id) {
        return cb?.({ ok: false, message: "Phòng này thuộc về giáo viên khác." });
      }
      let cards = JSON.parse(JSON.stringify(DEFAULT_CARDS));
      let revealedArr = [];
      try { if (dbSession.cards_json) cards = JSON.parse(dbSession.cards_json); } catch {}
      try { if (dbSession.revealed_cards_json) revealedArr = JSON.parse(dbSession.revealed_cards_json); } catch {}

      room = {
        sessionId: dbSession.id,
        teacherId: dbSession.teacher_id,
        className: dbSession.class_name,
        maxStudents: dbSession.max_students,
        groupCount: dbSession.group_count,
        cards,
        activeCard: 0,
        revealedCards: new Set(revealedArr),
        onlineMap: new Map(),
        lastActivity: Date.now()
      };
      activeRooms.set(code, room);
    } else if (!isRoomOwner(socket, room)) {
      return cb?.({ ok: false, message: "Bạn không có quyền điều khiển phòng này." });
    }

    socket.join(code + ":teacher");
    socket.data = { role: "teacher", roomCode: code };
    cb?.({ ok: true, state: getRoomState(code, true) });
  });

  socket.on("teacher:config", ({ roomCode, maxStudents, groupCount }) => {
    const room = activeRooms.get(roomCode);
    if (!isRoomOwner(socket, room)) return;
    if (Number.isInteger(maxStudents) && maxStudents >= 1 && maxStudents <= 500) {
      room.maxStudents = maxStudents;
    }
    if (Number.isInteger(groupCount) && groupCount >= 1 && groupCount <= 20) {
      if (groupCount < room.groupCount) {
        db.prepare("UPDATE students SET group_idx = NULL WHERE session_id = ? AND group_idx >= ?").run(room.sessionId, groupCount);
      }
      room.groupCount = groupCount;
    }
    db.prepare("UPDATE sessions SET max_students = ?, group_count = ? WHERE id = ?").run(room.maxStudents, room.groupCount, room.sessionId);
    broadcastRoom(roomCode);
  });

  socket.on("teacher:groups", ({ roomCode, assignments }) => {
    const room = activeRooms.get(roomCode);
    if (!isRoomOwner(socket, room) || !Array.isArray(assignments)) return;
    const stmt = db.prepare("UPDATE students SET group_idx = ? WHERE id = ? AND session_id = ?");
    db.transaction((items) => {
      for (const i of items) {
        const g = (i.group === null || i.group === undefined) ? null : Number(i.group);
        if (g === null || (Number.isInteger(g) && g >= 0 && g < room.groupCount)) {
          stmt.run(g, Number(i.id), room.sessionId);
        }
      }
    })(assignments);
    broadcastRoom(roomCode);
  });

  // Giáo viên xóa học sinh gõ nhầm tên khỏi phòng
  socket.on("teacher:kickStudent", ({ roomCode, studentId }, cb) => {
    const room = activeRooms.get(roomCode);
    if (!isRoomOwner(socket, room)) return cb?.({ ok: false });
    const sid = Number(studentId);
    const targetSocketId = room.onlineMap.get(sid);

    db.transaction(() => {
      db.prepare("DELETE FROM answers WHERE session_id = ? AND student_id = ?").run(room.sessionId, sid);
      db.prepare("DELETE FROM students WHERE session_id = ? AND id = ?").run(room.sessionId, sid);
    })();

    room.onlineMap.delete(sid);
    if (targetSocketId) {
      io.to(targetSocketId).emit("student:kicked", { message: "Giáo viên đã mời em ra khỏi phòng." });
    }
    broadcastRoom(roomCode);
    cb?.({ ok: true });
  });

  socket.on("teacher:addCard", ({ roomCode, code, condition, optionA, optionB, answer, why }, cb) => {
    const room = activeRooms.get(roomCode);
    if (!isRoomOwner(socket, room)) return cb?.({ ok: false, message: "Không có quyền." });
    if (room.cards.length >= 30) return cb?.({ ok: false, message: "Tối đa 30 thẻ câu hỏi mỗi phòng." });

    const cleanCond = String(condition || "").trim().slice(0, 300);
    const optA = String(optionA || "TƯỚI").trim().slice(0, 40) || "TƯỚI";
    const optB = String(optionB || "KHÔNG TƯỚI").trim().slice(0, 40) || "KHÔNG TƯỚI";
    const cleanAns = answer === "B" ? optB : optA;
    const cleanCode = String(code || "").trim().slice(0, 12) || ("C" + (room.cards.length + 1));
    const cleanWhy = String(why || "").trim().slice(0, 300);

    if (!cleanCond) return cb?.({ ok: false, message: "Vui lòng nhập nội dung tình huống." });

    room.cards.push({ code: cleanCode, condition: cleanCond, optionA: optA, optionB: optB, answer: cleanAns, why: cleanWhy });
    saveRoomMeta(room);
    broadcastRoom(roomCode);
    cb?.({ ok: true, message: "Đã thêm thẻ " + cleanCode });
  });

  socket.on("teacher:deleteCard", ({ roomCode, cardIdx }, cb) => {
    const room = activeRooms.get(roomCode);
    if (!isRoomOwner(socket, room)) return cb?.({ ok: false, message: "Không có quyền." });
    if (room.cards.length <= 1) return cb?.({ ok: false, message: "Phải giữ lại ít nhất 1 câu hỏi." });
    if (!Number.isInteger(cardIdx) || cardIdx < 0 || cardIdx >= room.cards.length) return cb?.({ ok: false, message: "Thẻ không tồn tại." });

    db.transaction(() => {
      db.prepare("DELETE FROM answers WHERE session_id = ? AND card_idx = ?").run(room.sessionId, cardIdx);
      db.prepare("UPDATE answers SET card_idx = card_idx - 1 WHERE session_id = ? AND card_idx > ?").run(room.sessionId, cardIdx);
    })();

    room.cards.splice(cardIdx, 1);
    const nextRevealed = new Set();
    room.revealedCards.forEach(idx => {
      if (idx < cardIdx) nextRevealed.add(idx);
      else if (idx > cardIdx) nextRevealed.add(idx - 1);
    });
    room.revealedCards = nextRevealed;
    if (room.activeCard >= room.cards.length) room.activeCard = room.cards.length - 1;

    saveRoomMeta(room);
    recalculateScores(room.sessionId);
    broadcastRoom(roomCode);
    cb?.({ ok: true });
  });

  socket.on("teacher:card", ({ roomCode, activeCard, reveal }) => {
    const room = activeRooms.get(roomCode);
    if (!isRoomOwner(socket, room)) return;

    if (Number.isInteger(activeCard) && activeCard >= 0 && activeCard < room.cards.length) {
      room.activeCard = activeCard;
    }

    if (reveal === true) {
      const idx = room.activeCard;
      room.revealedCards.add(idx);
      saveRoomMeta(room);

      db.transaction(() => {
        const pending = db.prepare("SELECT id, student_id, is_correct FROM answers WHERE session_id = ? AND card_idx = ? AND scored = 0").all(room.sessionId, idx);
        const addScore = db.prepare("UPDATE students SET score = score + 10 WHERE id = ?");
        const markScored = db.prepare("UPDATE answers SET scored = 1 WHERE id = ?");
        for (const ans of pending) {
          if (ans.is_correct === 1) addScore.run(ans.student_id);
          markScored.run(ans.id);
        }
      })();
    }

    broadcastRoom(roomCode);
  });

  socket.on("teacher:resetRound", ({ roomCode }) => {
    const room = activeRooms.get(roomCode);
    if (!isRoomOwner(socket, room)) return;
    db.prepare("DELETE FROM answers WHERE session_id = ?").run(room.sessionId);
    db.prepare("UPDATE students SET score = 0 WHERE session_id = ?").run(room.sessionId);
    room.activeCard = 0;
    room.revealedCards.clear();
    saveRoomMeta(room);
    broadcastRoom(roomCode);
  });

  socket.on("teacher:resetScores", ({ roomCode }) => {
    const room = activeRooms.get(roomCode);
    if (!isRoomOwner(socket, room)) return;
    db.prepare("UPDATE students SET score = 0 WHERE session_id = ?").run(room.sessionId);
    broadcastRoom(roomCode);
  });

  // Học sinh tham gia (có bảo vệ bằng student_token chống giả mạo tên)
  socket.on("student:join", ({ roomCode, name, token }, cb) => {
    if (!throttleSocket(socket)) return cb?.({ ok: false, message: "Thao tác quá nhanh." });
    const code = String(roomCode || "").trim().toUpperCase();
    const cleanName = String(name || "").trim().slice(0, 45);
    if (!code || !cleanName) return cb?.({ ok: false, message: "Vui lòng nhập đầy đủ mã phòng và họ tên." });

    const room = activeRooms.get(code);
    if (!room) return cb?.({ ok: false, message: "Phòng học không tồn tại hoặc giáo viên chưa mở phòng." });

    let student = db.prepare("SELECT * FROM students WHERE session_id = ? AND LOWER(name) = LOWER(?)").get(room.sessionId, cleanName);
    let studentToken = token;

    if (student) {
      const isOnline = room.onlineMap.has(student.id);
      if (isOnline && student.token && student.token !== token) {
        return cb?.({ ok: false, message: "Tên này đang có bạn sử dụng trong phòng. Em hãy thêm tên đệm hoặc số nhé!" });
      }
      studentToken = student.token || crypto.randomBytes(16).toString("hex");
      if (!student.token) db.prepare("UPDATE students SET token = ? WHERE id = ?").run(studentToken, student.id);
    } else {
      const count = db.prepare("SELECT COUNT(*) as c FROM students WHERE session_id = ?").get(room.sessionId).c;
      if (count >= room.maxStudents) return cb?.({ ok: false, message: `Phòng đã đủ sĩ số tối đa ${room.maxStudents} học sinh.` });
      studentToken = crypto.randomBytes(16).toString("hex");
      const res = db.prepare("INSERT INTO students (session_id, name, group_idx, score, token) VALUES (?, ?, NULL, 0, ?)").run(room.sessionId, cleanName, studentToken);
      student = { id: res.lastInsertRowid, name: cleanName, group_idx: null, score: 0, token: studentToken };
    }

    room.onlineMap.set(student.id, socket.id);
    socket.join(code + ":student");
    socket.data = { role: "student", roomCode: code, studentId: student.id, name: student.name };
    broadcastRoom(code);
    cb?.({ ok: true, token: studentToken, student: { id: student.id, name: student.name, group: student.group_idx }, state: getRoomState(code, false) });
  });

  socket.on("student:answer", ({ roomCode, answer, explain }, cb) => {
    if (!throttleSocket(socket)) return cb?.({ ok: false, message: "Đang xử lý..." });
    const room = activeRooms.get(roomCode);
    if (!room || socket.data.role !== "student") return;

    if (room.revealedCards.has(room.activeCard)) {
      return cb?.({ ok: false, message: "Thầy/cô đã công bố đáp án thẻ này rồi!" });
    }

    const student = db.prepare("SELECT * FROM students WHERE id = ?").get(socket.data.studentId);
    if (!student || student.group_idx === null) return cb?.({ ok: false, message: "Em chưa được xếp vào đội." });

    const card = room.cards[room.activeCard];
    if (!card) return cb?.({ ok: false, message: "Thẻ không hợp lệ." });

    // Kiểm tra đáp án hợp lệ (chặn gửi chuỗi tùy ý qua F12)
    if (answer !== card.optionA && answer !== card.optionB) {
      return cb?.({ ok: false, message: "Phương án chọn không hợp lệ." });
    }

    const existed = db.prepare("SELECT id FROM answers WHERE session_id = ? AND student_id = ? AND card_idx = ?").get(room.sessionId, student.id, room.activeCard);
    if (existed) return cb?.({ ok: false, message: "Em đã gửi đáp án cho thẻ này rồi." });

    const isCorrect = answer === card.answer ? 1 : 0;
    db.prepare(`
      INSERT INTO answers (session_id, student_id, student_name, group_idx, card_idx, card_code, answer, is_correct, scored, explain)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
    `).run(room.sessionId, student.id, student.name, student.group_idx, room.activeCard, card.code, answer, isCorrect, String(explain || "").trim().slice(0, 250));

    broadcastRoom(roomCode);
    cb?.({ ok: true, message: "Đã gửi! Chờ thầy/cô công bố đáp án nhé." });
  });

  socket.on("disconnect", () => {
    const { role, roomCode, studentId } = socket.data || {};
    if (role === "student" && roomCode && studentId) {
      const room = activeRooms.get(roomCode);
      if (room && room.onlineMap.get(studentId) === socket.id) {
        room.onlineMap.delete(studentId);
        broadcastRoom(roomCode);
      }
    }
  });
});

server.listen(PORT, () => console.log(`Server chạy tại http://localhost:${PORT} | Mã mời GV: ${INVITE_CODE}`));