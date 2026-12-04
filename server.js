"use strict";

/* ================================================================
   БЛОК 1. ЗАВИСИМОСТИ И ПЕРЕМЕННЫЕ ОКРУЖЕНИЯ
   ================================================================ */
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { Bot, InlineKeyboard, GrammyError, HttpError } = require("grammy");
const { Pool } = require("pg");

const BOT_TOKEN = String(process.env.BOT_TOKEN || "").trim();
const ADMIN_ID = Number(String(process.env.ADMIN_ID || "").trim());
const APP_URL = String(process.env.APP_URL || "").trim().replace(/\/+$/, "");
const DATABASE_URL = String(process.env.DATABASE_URL || "").trim();
const APP_SHORT_NAME = String(process.env.APP_SHORT_NAME || "").trim();
const PORT = Number(process.env.PORT || 3000);

if (!BOT_TOKEN || !Number.isFinite(ADMIN_ID) || ADMIN_ID <= 0 || !APP_URL) {
  console.error("Нужны корректные переменные: BOT_TOKEN, ADMIN_ID (число), APP_URL");
  process.exit(1);
}

const DB_FILE = path.join(process.cwd(), "db.json");
const AUTH_MAX_AGE_SEC = 3600;

/* ================================================================
   БЛОК 2. ХРАНИЛИЩЕ
   db.json + облачная копия в Supabase (Render Free стирает файлы).
   ================================================================ */
const emptyDb = () => ({ giveaways: {}, seq: 1, emoji: {} });
let db = emptyDb();
let saveTimer = null;
let cloudReady = false;

const pool = DATABASE_URL
  ? new Pool({
      connectionString: DATABASE_URL,
      max: 3,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 15000,
      ssl: { rejectUnauthorized: false }
    })
  : null;

if (pool) pool.on("error", (e) => console.error("PG pool error:", e.message));

function normalizeDb(d) {
  if (!d || typeof d !== "object") return emptyDb();
  if (!d.giveaways) d.giveaways = {};
  if (!d.seq) d.seq = 1;
  if (!d.emoji) d.emoji = {};
  return d;
}

function readLocal() {
  try {
    if (fs.existsSync(DB_FILE)) return normalizeDb(JSON.parse(fs.readFileSync(DB_FILE, "utf8")));
  } catch (e) {
    console.error("db.json read error:", e.message);
  }
  return null;
}

function save() {
  try {
    fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2), "utf8");
  } catch (e) {
    console.error("db.json write error:", e.message);
  }
  if (!pool || !cloudReady) return;
  if (saveTimer) clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    pool
      .query(
        "INSERT INTO bot_state (id, data) VALUES (1, $1::jsonb) ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data",
        [JSON.stringify(db)]
      )
      .catch((e) => console.error("Cloud save error:", e.message));
  }, 400);
}

async function initStorage() {
  const local = readLocal();
  if (local) db = local;

  if (!pool) {
    console.log("DATABASE_URL не задан: только db.json.");
    return;
  }

  await pool.query(`
    CREATE TABLE IF NOT EXISTS bot_state (
      id INTEGER PRIMARY KEY,
      data JSONB NOT NULL
    )
  `);
  cloudReady = true;

  const res = await pool.query("SELECT data FROM bot_state WHERE id = 1");
  if (res.rows.length && res.rows[0].data && res.rows[0].data.giveaways) {
    db = normalizeDb(res.rows[0].data);
    console.log("Состояние восстановлено из облака.");
  } else {
    save();
    console.log("Облачное хранилище создано.");
  }
}

/* ================================================================
   БЛОК 3. БОТ, АДМИН, ОБЁРТКИ
   ================================================================ */
const bot = new Bot(BOT_TOKEN);
let botUsername = "";

// Флаг: пробовали ли уже премиум-эмодзи и получили отказ.
let premiumBlocked = false;

function isAdmin(ctx) {
  return !!ctx.from && Number(ctx.from.id) === ADMIN_ID;
}

async function deny(ctx) {
  await ctx.reply("Эта команда только для организатора розыгрышей.").catch(() => {});
}

function adminOnly(handler) {
  return async (ctx) => {
    if (!isAdmin(ctx)) return deny(ctx);
    try {
      await handler(ctx);
    } catch (e) {
      console.error("Handler error:", e);
      await ctx.reply("Ошибка: " + (e.description || e.message || "неизвестная")).catch(() => {});
    }
  };
}

/* ================================================================
   БЛОК 4. ПРЕМИУМ-ЭМОДЗИ
   Слоты — какие эмодзи где ставить. Значения берём из db.emoji,
   которые админ прислал боту и сохранил командой /emoji.
   ================================================================ */
const EMOJI_SLOTS = ["gift", "trophy", "fire", "star", "check", "clock"];

// Запасной обычный эмодзи для каждого слота.
const FALLBACK = {
  gift: "🎁",
  trophy: "🏆",
  fire: "🔥",
  star: "✨",
  check: "✅",
  clock: "⏳"
};

function slotEmoji(slot) {
  const rec = db.emoji[slot];
  return rec && rec.emoji ? rec.emoji : FALLBACK[slot] || "•";
}

// Длина строки в UTF-16 code units — именно так Telegram считает offset.
function u16len(s) {
  return Buffer.byteLength(String(s), "utf16le") / 2;
}

/* Собирает текст + entities для премиум-эмодзи.
   parts: массив строк и объектов { slot: "gift" }.
   Возвращает { text, entities }. */
function buildRich(parts) {
  let text = "";
  const entities = [];

  for (const p of parts) {
    if (typeof p === "string") {
      text += p;
      continue;
    }
    const slot = p.slot;
    const rec = db.emoji[slot];
    const ch = slotEmoji(slot);
    if (rec && rec.id) {
      entities.push({
        type: "custom_emoji",
        offset: u16len(text),
        length: u16len(ch),
        custom_emoji_id: String(rec.id)
      });
    }
    text += ch;
  }
  return { text, entities };
}

/* Универсальная отправка: сначала с премиум-эмодзи,
   при отказе Telegram — то же сообщение обычными эмодзи.
   Так пост в канал никогда не ломается. */
async function sendRich(chatId, parts, extra) {
  const rich = buildRich(parts);
  const plain = buildRichPlain(parts);
  const opts = Object.assign({}, extra || {});

  if (rich.entities.length && !premiumBlocked) {
    try {
      return await bot.api.sendMessage(chatId, rich.text, Object.assign({}, opts, {
        entities: rich.entities
      }));
    } catch (e) {
      const d = String(e.description || e.message || "");
      console.error("Premium emoji rejected:", d);
      // Запоминаем отказ, чтобы не спамить запросами.
      if (/custom emoji|CUSTOM_EMOJI|premium|PREMIUM/i.test(d)) premiumBlocked = true;
    }
  }
  return await bot.api.sendMessage(chatId, plain, opts);
}

function buildRichPlain(parts) {
  return parts.map((p) => (typeof p === "string" ? p : slotEmoji(p.slot))).join("");
}

/* ================================================================
   БЛОК 5. ПРОВЕРКА ПОДПИСИ initData (HMAC-SHA256, WebAppData)
   ================================================================ */
function verifyInitData(initData) {
  if (!initData || typeof initData !== "string") return { ok: false, error: "no_initdata" };

  let params;
  try {
    params = new URLSearchParams(initData);
  } catch (e) {
    return { ok: false, error: "bad_signature" };
  }

  const hash = params.get("hash");
  if (!hash) return { ok: false, error: "bad_signature" };

  const pairs = [];
  for (const [k, v] of params.entries()) {
    if (k === "hash") continue;
    pairs.push(k + "=" + v);
  }
  pairs.sort();

  const secretKey = crypto.createHmac("sha256", "WebAppData").update(BOT_TOKEN).digest();
  const computed = crypto.createHmac("sha256", secretKey).update(pairs.join("\n")).digest("hex");

  const a = Buffer.from(computed, "hex");
  const b = Buffer.from(hash, "hex");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { ok: false, error: "bad_signature" };
  }

  const authDate = Number(params.get("auth_date") || 0);
  const now = Math.floor(Date.now() / 1000);
  if (!authDate || now - authDate > AUTH_MAX_AGE_SEC || authDate - now > 300) {
    return { ok: false, error: "stale_auth" };
  }

  let user = null;
  try {
    user = JSON.parse(params.get("user") || "null");
  } catch (e) {
    user = null;
  }
  if (!user || !user.id) return { ok: false, error: "bad_signature" };

  return { ok: true, user };
}

/* ================================================================
   БЛОК 6. HTTP-СЕРВЕР + CORS
   ================================================================ */
const ALLOWED_ORIGIN_RE = /^https:\/\/[a-z0-9-]+\.github\.io$/i;

function corsHeaders(req) {
  const origin = req.headers.origin || "";
  return {
    "Access-Control-Allow-Origin": ALLOWED_ORIGIN_RE.test(origin) ? origin : "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin"
  };
}

function sendJson(req, res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, Object.assign({}, corsHeaders(req), {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Content-Length": Buffer.byteLength(body)
  }));
  res.end(body);
}

function readBody(req, limit = 64 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > limit) {
        reject(new Error("too_large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function publicGiveaway(g) {
  return {
    id: g.id,
    title: g.title,
    description: g.description,
    prizes: g.prizes,
    displayCount: g.displayCount,
    createdAt: g.createdAt,
    deadline: g.deadline || null,
    status: g.status,
    winner: g.winner
      ? { name: g.winner.first_name, username: g.winner.username || null }
      : null
  };
}

const rateMap = new Map();
function rateLimited(key) {
  const now = Date.now();
  if (now - (rateMap.get(key) || 0) < 1500) return true;
  rateMap.set(key, now);
  if (rateMap.size > 5000) rateMap.clear();
  return false;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  const route = url.pathname;

  if (req.method === "OPTIONS") {
    res.writeHead(204, corsHeaders(req));
    res.end();
    return;
  }

  if (route === "/" || route === "/health") {
    sendJson(req, res, 200, {
      ok: true,
      service: "cancelarka",
      bot: botUsername || null,
      giveaways: Object.keys(db.giveaways).length,
      premiumBlocked,
      time: Date.now()
    });
    return;
  }

  if (route === "/api/giveaway" && req.method === "GET") {
    const id = String(url.searchParams.get("id") || "").trim();
    const g = db.giveaways[id];
    if (!g) return sendJson(req, res, 404, { ok: false, error: "not_found" });
    sendJson(req, res, 200, { ok: true, giveaway: publicGiveaway(g) });
    return;
  }

  if (route === "/api/join" && req.method === "POST") {
    let payload;
    try {
      payload = JSON.parse((await readBody(req)) || "{}");
    } catch (e) {
      return sendJson(req, res, 400, { ok: false, error: "server_error" });
    }

    const gid = String(payload.gid || "").trim();
    const ip = String(req.headers["x-forwarded-for"] || "").split(",")[0].trim() || "local";
    if (rateLimited(ip + ":" + gid)) {
      return sendJson(req, res, 429, { ok: false, error: "rate_limited" });
    }

    const check = verifyInitData(payload.initData);
    if (!check.ok) return sendJson(req, res, 401, { ok: false, error: check.error });

    const g = db.giveaways[gid];
    if (!g) return sendJson(req, res, 404, { ok: false, error: "not_found" });
    if (g.status === "ended") return sendJson(req, res, 409, { ok: false, error: "closed" });
    if (g.deadline && Date.now() >= g.deadline) {
      return sendJson(req, res, 409, { ok: false, error: "expired" });
    }

    const u = check.user;
    if (g.participants.some((p) => p.id === u.id)) {
      return sendJson(req, res, 409, { ok: false, error: "already" });
    }

    g.participants.push({
      id: u.id,
      first_name: u.first_name || "Без имени",
      username: u.username || null,
      joinedAt: Date.now()
    });

    // АВТОПРИБАВЛЕНИЕ ВИТРИНЫ: +1 за каждое реальное участие.
    g.displayCount = Number(g.displayCount || 0) + 1;
    save();

    sendJson(req, res, 200, { ok: true, displayCount: g.displayCount, joined: true });

    // Обновляем кнопки во всех постах, чтобы число росло на глазах.
    refreshButtons(g).catch((e) => console.error("refreshButtons:", e.message));

    const uname = u.username ? "@" + u.username : "без юзернейма";
    sendRich(ADMIN_ID, [
      { slot: "check" }, " Новый участник!\n\n",
      "Розыгрыш: ", g.title, "\n",
      "Имя: ", u.first_name || "Без имени", "\n",
      "Юзернейм: ", uname, "\n",
      "ID: ", String(u.id), "\n\n",
      "Реально участников: ", String(g.participants.length), "\n",
      "На кнопке теперь: ", String(g.displayCount)
    ]).catch((e) => console.error("notify:", e.message));

    return;
  }

  sendJson(req, res, 404, { ok: false, error: "not_found" });
});

/* ================================================================
   БЛОК 7. ССЫЛКИ, КНОПКИ, ТЕКСТ ПОСТА
   В тексте поста НЕТ числа участников — только на кнопке.
   ================================================================ */
function appLink(gid) {
  return APP_URL + "/?g=" + encodeURIComponent(gid);
}

function directLink(gid) {
  const base = APP_SHORT_NAME
    ? "https://t.me/" + botUsername + "/" + APP_SHORT_NAME
    : "https://t.me/" + botUsername;
  return base + "?startapp=" + encodeURIComponent(gid);
}

function btnLabel(g) {
  return "Участвовать! (" + g.displayCount + ")";
}

// Иконка на кнопке — премиум-эмодзи, если разрешено.
function applyIcon(kb, slot) {
  const rec = db.emoji[slot];
  if (rec && rec.id && !premiumBlocked) {
    try {
      kb.icon(String(rec.id));
    } catch (e) {
      // Старая версия grammY или отказ — просто без иконки.
    }
  }
  return kb;
}

function privateKeyboard(g) {
  const kb = new InlineKeyboard().webApp(btnLabel(g), appLink(g.id));
  return applyIcon(kb, "fire");
}

function channelKeyboard(g) {
  const kb = new InlineKeyboard().url(btnLabel(g), directLink(g.id));
  return applyIcon(kb, "fire");
}

// Перерисовка кнопок во всех постах розыгрыша.
async function refreshButtons(g) {
  for (const p of g.posts) {
    try {
      const kb = p.kind === "channel" ? channelKeyboard(g) : privateKeyboard(g);
      await bot.api.editMessageReplyMarkup(p.chat_id, p.message_id, { reply_markup: kb });
    } catch (e) {
      const d = String(e.description || e.message || "");
      if (/message is not modified/i.test(d)) continue;
      console.error("edit button:", d);
    }
  }
}

// Текст поста: без строки с числом участников.
function postParts(g) {
  const prizes = g.prizes.map((p, i) => (i + 1) + ". " + p).join("\n");
  const term = g.deadline
    ? new Date(g.deadline).toLocaleString("ru-RU", { timeZone: "Europe/Moscow" }) + " (МСК)"
    : "без ограничения, до команды организатора";

  return [
    { slot: "gift" }, " ", g.title, "\n\n",
    g.description, "\n\n",
    { slot: "trophy" }, " Призы:\n", prizes, "\n\n",
    { slot: "clock" }, " Итоги: ", term, "\n\n",
    { slot: "star" }, " Победитель выбирается криптографически случайно\nсреди реально зарегистрированных участников.\n\n",
    "Жми кнопку ниже, чтобы войти в игру."
  ];
}

/* ================================================================
   БЛОК 7.5. МЕДИА НАД ТЕКСТОМ (фото / GIF / видео)
   Новое: розыгрыш может иметь картинку, гифку или видео.
   Храним file_id — Telegram отдаёт файл сам, сервер не качает.
   Подпись к медиа ограничена 1024 символами, поэтому при
   длинном тексте отправляем медиа отдельно, а текст следом.
   ================================================================ */
const CAPTION_LIMIT = 1024;

// Слова, которыми можно пропустить шаг медиа.
const SKIP_WORDS = ["-", "—", "пропустить", "skip", "нет", "no", "без медиа", "0"];

function isSkip(text) {
  return SKIP_WORDS.includes(String(text || "").trim().toLowerCase());
}

/* Определяем тип медиа из сообщения админа.
   Возвращает { type, file_id } или null. */
function detectMedia(msg) {
  if (!msg) return null;

  // Фото: берём самый крупный вариант.
  if (Array.isArray(msg.photo) && msg.photo.length) {
    let best = msg.photo[0];
    for (const p of msg.photo) {
      if ((p.file_size || 0) > (best.file_size || 0)) best = p;
    }
    return { type: "photo", file_id: best.file_id };
  }

  // GIF / анимация.
  if (msg.animation && msg.animation.file_id) {
    return { type: "animation", file_id: msg.animation.file_id };
  }

  // Видео.
  if (msg.video && msg.video.file_id) {
    return { type: "video", file_id: msg.video.file_id };
  }

  // Файл-документ: принимаем только картинки, гифки и видео.
  if (msg.document && msg.document.file_id) {
    const mime = String(msg.document.mime_type || "");
    if (mime === "image/gif") return { type: "animation", file_id: msg.document.file_id };
    if (mime.startsWith("image/")) return { type: "photo", file_id: msg.document.file_id };
    if (mime.startsWith("video/")) return { type: "video", file_id: msg.document.file_id };
    return null;
  }

  return null;
}

function mediaMethodName(type) {
  if (type === "photo") return "sendPhoto";
  if (type === "animation") return "sendAnimation";
  if (type === "video") return "sendVideo";
  return null;
}

function mediaLabel(type) {
  if (type === "photo") return "Фото";
  if (type === "animation") return "GIF";
  if (type === "video") return "Видео";
  return "Медиа";
}

/* Отправка одного медиа-сообщения.
   caption может быть пустым — тогда медиа без подписи. */
async function sendMedia(chatId, media, caption, entities, keyboard) {
  const method = mediaMethodName(media.type);
  if (!method) throw new Error("unknown media type");

  const opts = {};
  if (keyboard) opts.reply_markup = keyboard;
  if (caption) {
    opts.caption = caption;
    if (entities && entities.length) opts.caption_entities = entities;
  }
  return await bot.api[method](chatId, media.file_id, opts);
}

/* ГЛАВНАЯ ФУНКЦИЯ ОТПРАВКИ ПОСТА.
   Сама решает: медиа+подпись одним сообщением,
   или медиа отдельно + текст с кнопкой.
   kind: "private" | "channel" — определяет тип кнопки.
   Возвращает { message_id, note }. */
async function sendPost(chatId, g, kind) {
  const parts = postParts(g);
  const rich = buildRich(parts);
  const plain = buildRichPlain(parts);
  const media = g.media && g.media.file_id ? g.media : null;

  // Кнопки: сначала «родная» для чата, потом запасная ссылка.
  const kbPrimary = kind === "channel" ? channelKeyboard(g) : privateKeyboard(g);
  const kbFallback = kind === "channel" ? channelKeyboard(g) : channelKeyboard(g);

  let note = "";

  /* ---------- ВАРИАНТ 1: БЕЗ МЕДИА (как было раньше) ---------- */
  if (!media) {
    const attempts = [];
    if (rich.entities.length && !premiumBlocked) {
      attempts.push({ text: rich.text, entities: rich.entities, kb: kbPrimary });
      attempts.push({ text: rich.text, entities: rich.entities, kb: kbFallback });
    }
    attempts.push({ text: plain, entities: undefined, kb: kbPrimary });
    attempts.push({ text: plain, entities: undefined, kb: kbFallback });

    for (let i = 0; i < attempts.length; i++) {
      const a = attempts[i];
      try {
        const opts = { reply_markup: a.kb };
        if (a.entities) opts.entities = a.entities;
        const msg = await bot.api.sendMessage(chatId, a.text, opts);
        if (kind === "private" && i % 2 === 1) note += "Использована кнопка-ссылка вместо web_app.\n";
        return { message_id: msg.message_id, note };
      } catch (e) {
        const d = String(e.description || e.message || "");
        console.error("sendPost text attempt failed:", d);
        if (/custom emoji|premium/i.test(d)) premiumBlocked = true;
      }
    }
    throw new Error("Не удалось отправить текстовый пост");
  }

  /* ---------- ВАРИАНТ 2: МЕДИА + ПОДПИСЬ ОДНИМ ПОСТОМ ---------- */
  const fitsRich = u16len(rich.text) <= CAPTION_LIMIT;
  const fitsPlain = u16len(plain) <= CAPTION_LIMIT;

  if (fitsPlain) {
    const tries = [];
    if (rich.entities.length && !premiumBlocked && fitsRich) {
      tries.push({ cap: rich.text, ents: rich.entities, kb: kbPrimary });
      tries.push({ cap: rich.text, ents: rich.entities, kb: kbFallback });
    }
    tries.push({ cap: plain, ents: undefined, kb: kbPrimary });
    tries.push({ cap: plain, ents: undefined, kb: kbFallback });

    for (let i = 0; i < tries.length; i++) {
      const t = tries[i];
      try {
        const msg = await sendMedia(chatId, media, t.cap, t.ents, t.kb);
        if (kind === "private" && i % 2 === 1) note += "Использована кнопка-ссылка вместо web_app.\n";
        return { message_id: msg.message_id, note };
      } catch (e) {
        const d = String(e.description || e.message || "");
        console.error("sendPost media+caption failed:", d);
        if (/custom emoji|premium/i.test(d)) premiumBlocked = true;
        // Если файл вдруг недоступен — выходим на текстовый запасной путь.
        if (/wrong file identifier|file.*not found|MEDIA_CAPTION_TOO_LONG/i.test(d)) break;
      }
    }
  } else {
    note += "Текст длиннее лимита подписи — медиа отправлено отдельно.\n";
  }

  /* ---------- ВАРИАНТ 3: МЕДИА ОТДЕЛЬНО, ТЕКСТ С КНОПКОЙ СЛЕДОМ ---------- */
  let mediaOk = false;
  try {
    await sendMedia(chatId, media, "", null, null);
    mediaOk = true;
  } catch (e) {
    console.error("sendPost media alone failed:", e.description || e.message);
    note += "Медиа отправить не удалось, публикую только текст.\n";
  }

  const attempts = [];
  if (rich.entities.length && !premiumBlocked) {
    attempts.push({ text: rich.text, entities: rich.entities, kb: kbPrimary });
    attempts.push({ text: rich.text, entities: rich.entities, kb: kbFallback });
  }
  attempts.push({ text: plain, entities: undefined, kb: kbPrimary });
  attempts.push({ text: plain, entities: undefined, kb: kbFallback });

  for (let i = 0; i < attempts.length; i++) {
    const a = attempts[i];
    try {
      const opts = { reply_markup: a.kb };
      if (a.entities) opts.entities = a.entities;
      const msg = await bot.api.sendMessage(chatId, a.text, opts);
      if (kind === "private" && i % 2 === 1) note += "Использована кнопка-ссылка вместо web_app.\n";
      return { message_id: msg.message_id, note, mediaSeparate: mediaOk };
    } catch (e) {
      const d = String(e.description || e.message || "");
      console.error("sendPost split text failed:", d);
      if (/custom emoji|premium/i.test(d)) premiumBlocked = true;
    }
  }
  throw new Error("Не удалось отправить пост ни с медиа, ни текстом");
}

/* ================================================================
   БЛОК 8. ВЫБОР РОЗЫГРЫША
   ================================================================ */
function pickGiveaway(arg) {
  const id = String(arg || "").trim();
  if (id && db.giveaways[id]) return db.giveaways[id];
  const all = Object.values(db.giveaways).sort((a, b) => b.createdAt - a.createdAt);
  if (!all.length) return null;
  return all.find((g) => g.status === "active") || all[0];
}

/* ================================================================
   БЛОК 9. МАСТЕР СОЗДАНИЯ
   Теперь 6 шагов: добавлен шаг медиа после призов.
   ================================================================ */
const wizard = new Map();

const STEP_PROMPTS = {
  title: "Шаг 1/6. Введи название розыгрыша:",
  description: "Шаг 2/6. Введи описание (условия, детали):",
  prizes: "Шаг 3/6. Введи призы — каждый с новой строки:",
  media:
    "Шаг 4/6. Медиа над текстом (необязательно).\n\n" +
    "Пришли ОДНО вложение:\n" +
    "• фото\n" +
    "• GIF\n" +
    "• видео\n\n" +
    "Оно будет сверху, текст под ним.\n\n" +
    "Чтобы пропустить — напиши: -\n" +
    "(или слово «пропустить»)",
  displayCount:
    "Шаг 5/6. Стартовое число на кнопке (например 89).\n" +
    "Оно будет само расти на +1 при каждой реальной заявке.\n" +
    "В тексте поста числа не будет — только на кнопке.",
  hours:
    "Шаг 6/6. Срок в часах.\n" +
    "0 = без срока\n" +
    "2 = два часа\n" +
    "0.083 = примерно 5 минут"
};

function askStep(ctx, step) {
  return ctx.reply(STEP_PROMPTS[step]);
}

bot.command("new", adminOnly(async (ctx) => {
  wizard.set(ctx.from.id, { step: "title", draft: {} });
  await askStep(ctx, "title");
}));

bot.command("cancel", adminOnly(async (ctx) => {
  wizard.delete(ctx.from.id);
  await ctx.reply("Создание розыгрыша отменено.");
}));

/* ================================================================
   БЛОК 10. СПРАВКА, ДИАГНОСТИКА, ЭМОДЗИ
   ================================================================ */
const HELP =
  "Команды организатора:\n\n" +
  "/new — создать розыгрыш\n" +
  "/cancel — отменить создание\n" +
  "/publish — пост сюда\n" +
  "/publish_channel @канал — пост в канал\n" +
  "/list — реальные участники\n" +
  "/stats — реальное число против кнопки\n" +
  "/setcount N — задать число на кнопке\n" +
  "/end — завершить розыгрыш\n" +
  "/link — ссылка на Mini App\n" +
  "/emoji — премиум-эмодзи\n" +
  "/diag — диагностика\n" +
  "/help — справка\n\n" +
  "Можно указывать ID: /publish g2, /end g2";

bot.command("start", async (ctx) => {
  if (isAdmin(ctx)) {
    await ctx.reply("Привет! Я бот честных розыгрышей Cancelarka.\n\n" + HELP);
  } else {
    await ctx.reply(
      "Привет! Я провожу честные розыгрыши.\n\n" +
      "Открой пост в канале организатора и нажми кнопку «Участвовать»."
    );
  }
});

bot.command("help", async (ctx) => {
  if (isAdmin(ctx)) await ctx.reply(HELP);
  else await ctx.reply("Открой розыгрыш кнопкой под постом в канале.");
});

bot.command("diag", adminOnly(async (ctx) => {
  const all = Object.values(db.giveaways || {});
  const active = all.filter((g) => g.status === "active");
  let urlOk = false;
  try {
    urlOk = new URL(APP_URL).protocol === "https:";
  } catch (e) {}
  const g = pickGiveaway("");
  const slots = EMOJI_SLOTS.map((s) => s + ": " + (db.emoji[s] ? "задан" : "нет")).join("\n");

  await ctx.reply(
    "Диагностика:\n\n" +
    "Бот: @" + (botUsername || "НЕ ОПРЕДЕЛЁН") + "\n" +
    "APP_URL: " + APP_URL + "\n" +
    "URL корректный: " + (urlOk ? "да" : "НЕТ") + "\n" +
    "База подключена: " + (cloudReady ? "да" : "нет") + "\n" +
    "Премиум-эмодзи заблокированы: " + (premiumBlocked ? "да" : "нет") + "\n\n" +
    "Всего розыгрышей: " + all.length + "\n" +
    "Активных: " + active.length + "\n" +
    "Текущий: " + (g ? g.id + " (" + g.status + ")" : "нет") + "\n" +
    "Медиа текущего: " + (g && g.media ? mediaLabel(g.media.type) : "нет") + "\n\n" +
    "Слоты эмодзи:\n" + slots
  );
}));

bot.command("link", adminOnly(async (ctx) => {
  const g = pickGiveaway(ctx.match);
  if (!g) return ctx.reply("Розыгрышей пока нет. Создай через /new");
  await ctx.reply(
    "Розыгрыш: " + g.title + "\nID: " + g.id + "\n\n" +
    "Прямая ссылка Mini App:\n" + appLink(g.id) + "\n\n" +
    "Ссылка для канала:\n" + (botUsername ? directLink(g.id) : "username не определён")
  );
}));

/* Команда /emoji: показать сохранённые ID и инструкцию.
   Новые эмодзи запоминаются автоматически, когда админ их присылает. */
bot.command("emoji", adminOnly(async (ctx) => {
  const arg = String(ctx.match || "").trim();

  // /emoji reset — сбросить все
  if (arg === "reset") {
    db.emoji = {};
    premiumBlocked = false;
    save();
    return ctx.reply("Все премиум-эмодзи сброшены. Пришли новые сообщения с эмодзи.");
  }

  const lines = EMOJI_SLOTS.map((s) => {
    const r = db.emoji[s];
    return s + ": " + (r ? r.emoji + " (id " + r.id + ")" : "не задан → " + FALLBACK[s]);
  }).join("\n");

  await ctx.reply(
    "Премиум-эмодзи\n\n" + lines + "\n\n" +
    "Как задать:\n" +
    "1. Пришли мне сообщение с нужными премиум-эмодзи.\n" +
    "2. Я запомню их по порядку в слоты:\n" +
    EMOJI_SLOTS.join(", ") + "\n\n" +
    "Например пришли 6 эмодзи подряд — они займут все слоты.\n\n" +
    "Важно: в КАНАЛ премиум-эмодзи Telegram не пускает.\n" +
    "Там будут обычные. В личке — твои премиум.\n\n" +
    "/emoji reset — начать заново"
  );
}));

/* ================================================================
   БЛОК 11. ПУБЛИКАЦИЯ
   Теперь использует sendPost() — с медиа или без.
   ================================================================ */
bot.command("publish", adminOnly(async (ctx) => {
  const g = pickGiveaway(ctx.match);
  if (!g) return ctx.reply("Розыгрышей пока нет. Создай через /new");

  try {
    if (new URL(appLink(g.id)).protocol !== "https:") throw new Error("bad");
  } catch (e) {
    return ctx.reply(
      "APP_URL задан неверно.\nСейчас: " + APP_URL + "\n\n" +
      "Исправь в Render → Environment:\nhttps://твой-логин.github.io/cancelarka-app"
    );
  }

  let res;
  try {
    res = await sendPost(ctx.chat.id, g, "private");
  } catch (e) {
    return ctx.reply(
      "Не смог отправить пост.\n\nПричина: " + (e.description || e.message || "неизвестно") +
      "\n\nПроверь APP_URL и логи Render."
    );
  }

  g.posts.push({ chat_id: ctx.chat.id, message_id: res.message_id, kind: "private" });
  save();

  await ctx.reply(
    "Пост отправлен выше.\n" + (res.note || "") +
    (g.media ? "Медиа: " + mediaLabel(g.media.type) + "\n" : "") +
    "Число участников только на кнопке и растёт само.\n\n" +
    "Для канала: /publish_channel @твой_канал"
  );
}));

bot.command("publish_channel", adminOnly(async (ctx) => {
  const raw = String(ctx.match || "").trim();
  if (!raw) return ctx.reply("Формат: /publish_channel @username_канала");

  const parts = raw.split(/\s+/);
  const channel = parts[0];
  const g = pickGiveaway(parts[1] || "");

  if (!g) return ctx.reply("Розыгрышей пока нет. Создай через /new");
  if (!botUsername) return ctx.reply("Бот не определил username. Проверь BOT_TOKEN.");

  let res;
  try {
    res = await sendPost(channel, g, "channel");
  } catch (e) {
    return ctx.reply(
      "Не смог опубликовать в канал.\n\nПричина Telegram: " +
      (e.description || e.message || "неизвестно") + "\n\n" +
      "Проверь:\n" +
      "1. Бот админ в " + channel + "\n" +
      "2. Право Post Messages включено\n" +
      "3. Username канала верный, с @"
    );
  }

  g.posts.push({ chat_id: channel, message_id: res.message_id, kind: "channel" });
  save();

  await ctx.reply(
    "Опубликовано в " + channel + "\nID: " + g.id + "\n" +
    (g.media ? "Медиа: " + mediaLabel(g.media.type) + "\n" : "") +
    (res.note || "") +
    "Премиум-эмодзи в канал Telegram не пускает — там обычные.\n\n" +
    "Ссылка кнопки: " + directLink(g.id)
  );
}));

/* ================================================================
   БЛОК 12. СПИСКИ И СТАТИСТИКА
   ================================================================ */
bot.command("list", adminOnly(async (ctx) => {
  const g = pickGiveaway(ctx.match);
  if (!g) return ctx.reply("Розыгрышей пока нет.");
  if (!g.participants.length) return ctx.reply("«" + g.title + "»: реальных участников пока 0.");

  const lines = g.participants.map((p, i) => {
    const un = p.username ? "@" + p.username : "—";
    return (i + 1) + ". " + p.first_name + " | " + un + " | " + p.id;
  });

  for (let i = 0; i < lines.length; i += 40) {
    await ctx.reply(
      "«" + g.title + "» — участники " + (i + 1) + "–" + Math.min(i + 40, lines.length) +
      ":\n\n" + lines.slice(i, i + 40).join("\n")
    );
  }
}));

bot.command("stats", adminOnly(async (ctx) => {
  const list = Object.values(db.giveaways).sort((a, b) => b.createdAt - a.createdAt);
  if (!list.length) return ctx.reply("Розыгрышей пока нет.");

  const text = list.slice(0, 10).map((g) => {
    const st = g.status === "active" ? "идёт" : "завершён";
    const md = g.media ? " | " + mediaLabel(g.media.type) : "";
    return "• " + g.title + " (" + g.id + ")\n  реально: " + g.participants.length +
      " | на кнопке: " + g.displayCount + " | " + st + md;
  }).join("\n\n");

  await ctx.reply("Статистика:\n\n" + text);
}));

bot.command("setcount", adminOnly(async (ctx) => {
  const n = Number(String(ctx.match || "").trim());
  if (!Number.isFinite(n) || n < 0) return ctx.reply("Формат: /setcount 120");

  const g = pickGiveaway("");
  if (!g) return ctx.reply("Розыгрышей пока нет.");

  g.displayCount = Math.floor(n);
  save();
  await refreshButtons(g);
  await ctx.reply("Число на кнопке: " + g.displayCount + "\nДальше будет расти само при заявках.");
}));

/* ================================================================
   БЛОК 13. ЗАВЕРШЕНИЕ И ПОБЕДИТЕЛЬ
   ================================================================ */
async function finishGiveaway(g, reason) {
  if (g.status === "ended") return;
  g.status = "ended";
  g.winner = g.participants.length
    ? g.participants[crypto.randomInt(0, g.participants.length)]
    : null;
  save();

  if (g.winner) {
    const un = g.winner.username ? "@" + g.winner.username : "без юзернейма";
    await sendRich(ADMIN_ID, [
      { slot: "trophy" }, " Итоги розыгрыша «", g.title, "»\n",
      "Причина: ", reason, "\n\n",
      "Победитель: ", g.winner.first_name, "\n",
      "Юзернейм: ", un, "\n",
      "ID: ", String(g.winner.id), "\n\n",
      "Реально участвовало: ", String(g.participants.length), "\n",
      "На кнопке было: ", String(g.displayCount)
    ]).catch((e) => console.error(e.message));

    const congrats = [
    { slot: "trophy" }, " Итоги розыгрыша «", g.title, "»\n\n",
    "Победители были автоматически определены!\n\nДля получения награды просьба связаться: @cancelarity", "\n\n",
    { slot: "fire" }, " Поздравляем! Организатор свяжется лично."
];

    for (const p of g.posts.filter((x) => x.kind === "channel")) {
      await sendRich(p.chat_id, congrats).catch((e) => console.error(e.message));
    }
  } else {
    await sendRich(ADMIN_ID, [
      { slot: "clock" }, " Розыгрыш «", g.title, "» завершён (", reason,
      "), но реальных участников не было. Победитель не выбран."
    ]).catch((e) => console.error(e.message));
  }
}

bot.command("end", adminOnly(async (ctx) => {
  const g = pickGiveaway(ctx.match);
  if (!g) return ctx.reply("Розыгрышей пока нет.");
  if (g.status === "ended") return ctx.reply("Этот розыгрыш уже завершён.");
  await finishGiveaway(g, "команда /end");
  await ctx.reply("Розыгрыш завершён. Итоги выше.");
}));

setInterval(() => {
  const now = Date.now();
  for (const g of Object.values(db.giveaways)) {
    if (g.status === "active" && g.deadline && now >= g.deadline) {
      finishGiveaway(g, "дедлайн").catch((e) => console.error("auto finish:", e.message));
    }
  }
}, 30000);

/* ================================================================
   БЛОК 13.5. ПРИЁМ МЕДИА НА ШАГЕ 4/6
   Ловим фото / GIF / видео / файл-картинку от админа.
   Стоит ДО обработчика текста, чтобы не мешать ему.
   ================================================================ */
bot.on(
  ["message:photo", "message:animation", "message:video", "message:document"],
  async (ctx, next) => {
    if (!isAdmin(ctx)) return await next();

    const w = wizard.get(ctx.from.id);

    // Медиа принимаем только на шаге media.
    if (!w || w.step !== "media") {
      await ctx.reply(
        "Медиа можно прислать только на шаге 4/6 при создании розыгрыша.\n" +
        "Начни: /new"
      ).catch(() => {});
      return;
    }

    const found = detectMedia(ctx.message);
    if (!found) {
      return ctx.reply(
        "Это не фото, не GIF и не видео.\n\n" +
        "Пришли картинку, гифку или видео.\n" +
        "Или напиши - чтобы пропустить."
      );
    }

    w.draft.media = found;
    w.step = "displayCount";
    await ctx.reply("Принято: " + mediaLabel(found.type) + ". Оно будет над текстом поста.");
    return askStep(ctx, "displayCount");
  }
);

/* ================================================================
   БЛОК 14. СБОР ПРЕМИУМ-ЭМОДЗИ ИЗ СООБЩЕНИЙ АДМИНА
   Присылаешь эмодзи — они пишутся в слоты по порядку.
   ================================================================ */
bot.on("message:text", async (ctx, next) => {
  const text = String(ctx.message?.text || "").trim();
  if (text.startsWith("/")) return await next();
  if (!isAdmin(ctx)) return await next();

  // Сначала пробуем собрать премиум-эмодзи из сообщения.
  const ents = (ctx.message.entities || []).filter((e) => e.type === "custom_emoji");
  if (ents.length && !wizard.has(ctx.from.id)) {
    const full = ctx.message.text;
    let idx = 0;
    const saved = [];

    for (const e of ents) {
      if (idx >= EMOJI_SLOTS.length) break;
      // Вырезаем эмодзи по UTF-16 offset/length.
      const units = [];
      for (const ch of full) {
        units.push(ch);
      }
      // Пересчитываем позицию в символах JS.
      let pos = 0;
      let start = -1;
      let end = -1;
      for (const ch of units) {
        const l = u16len(ch);
        if (pos === e.offset) start = units.indexOf(ch, 0);
        pos += l;
      }
      // Надёжнее: собираем через накопление.
      let acc = 0;
      let out = "";
      for (const ch of units) {
        const l = u16len(ch);
        if (acc >= e.offset && acc < e.offset + e.length) out += ch;
        acc += l;
      }
      const slot = EMOJI_SLOTS[idx++];
      db.emoji[slot] = { id: String(e.custom_emoji_id), emoji: out || FALLBACK[slot] };
      saved.push(slot + " → " + (out || FALLBACK[slot]));
    }

    premiumBlocked = false;
    save();

    return ctx.reply(
      "Запомнил премиум-эмодзи:\n\n" + saved.join("\n") + "\n\n" +
      "Они будут в личке. В канале Telegram их не пустит — там обычные.\n" +
      "Проверить: /emoji"
    );
  }

  const w = wizard.get(ctx.from.id);
  if (!w) return await next();

  try {
    if (w.step === "title") {
      if (!text) return ctx.reply("Название не может быть пустым:");
      w.draft.title = text.slice(0, 200);
      w.step = "description";
      return askStep(ctx, "description");
    }

    if (w.step === "description") {
      w.draft.description = text.slice(0, 2000);
      w.step = "prizes";
      return askStep(ctx, "prizes");
    }

    if (w.step === "prizes") {
      const prizes = text.split("\n").map((s) => s.trim()).filter(Boolean).slice(0, 20);
      if (!prizes.length) return ctx.reply("Нужен хотя бы один приз:");
      w.draft.prizes = prizes;
      w.step = "media";
      return askStep(ctx, "media");
    }

    // НОВЫЙ ШАГ: медиа можно пропустить словом.
    if (w.step === "media") {
      if (isSkip(text)) {
        w.draft.media = null;
        w.step = "displayCount";
        await ctx.reply("Хорошо, без медиа.");
        return askStep(ctx, "displayCount");
      }
      return ctx.reply(
        "На этом шаге пришли фото, GIF или видео.\n\n" +
        "Чтобы пропустить — напиши: -"
      );
    }

    if (w.step === "displayCount") {
      const n = Number(text.replace(",", "."));
      if (!Number.isFinite(n) || n < 0 || n > 100000000) {
        return ctx.reply("Нужно целое неотрицательное число, например 89:");
      }
      w.draft.displayCount = Math.floor(n);
      w.step = "hours";
      return askStep(ctx, "hours");
    }

    if (w.step === "hours") {
      const h = Number(text.replace(",", "."));
      if (!Number.isFinite(h) || h < 0 || h > 8760) {
        return ctx.reply("Нужно число часов от 0 до 8760:");
      }
      const now = Date.now();
      const id = "g" + String(db.seq++);
      db.giveaways[id] = {
        id,
        title: w.draft.title,
        description: w.draft.description,
        prizes: w.draft.prizes,
        media: w.draft.media || null,
        displayCount: w.draft.displayCount,
        createdAt: now,
        deadline: h > 0 ? now + Math.round(h * 3600000) : null,
        status: "active",
        participants: [],
        winner: null,
        posts: []
      };
      save();
      wizard.delete(ctx.from.id);

      return ctx.reply(
        "Готово! Розыгрыш создан.\n\nID: " + id + "\nНазвание: " + w.draft.title + "\n" +
        "Медиа: " + (w.draft.media ? mediaLabel(w.draft.media.type) : "нет") + "\n\n" +
        "/publish_channel @твой_канал — пост в канал\n" +
        "/publish — пост сюда\n" +
        "/link — ссылка"
      );
    }

    wizard.delete(ctx.from.id);
    await ctx.reply("Что-то сбилось. Начни заново: /new");
  } catch (e) {
    console.error("Wizard error:", e);
    wizard.delete(ctx.from.id);
    await ctx.reply("Ошибка шага: " + (e.message || "неизвестно") + "\nНачни заново: /new").catch(() => {});
  }
});

bot.on("message", async (ctx) => {
  if (isAdmin(ctx)) await ctx.reply("Я понимаю команды. Список: /help").catch(() => {});
});

bot.catch((err) => {
  const e = err.error;
  if (e instanceof GrammyError) console.error("Grammy error:", e.description);
  else if (e instanceof HttpError) console.error("Network error:", e.message);
  else console.error("Bot error:", e);
});

/* ================================================================
   БЛОК 15. ЗАПУСК
   ================================================================ */
(async () => {
  try {
    await initStorage();
  } catch (e) {
    console.error("Storage init failed:", e.message);
  }

  server.listen(PORT, "0.0.0.0", () => console.log("HTTP порт " + PORT));

  try {
    const me = await bot.api.getMe();
    botUsername = me.username;
    console.log("Бот: @" + botUsername);
  } catch (e) {
    console.error("getMe failed:", e.message);
  }

  bot.start({
    onStart: () => console.log("Бот запущен."),
    allowed_updates: ["message", "callback_query"]
  }).catch((e) => console.error("bot.start:", e.message));
})();

process.on("SIGTERM", () => {
  try {
    fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2), "utf8");
  } catch (e) {}
  process.exit(0);
});