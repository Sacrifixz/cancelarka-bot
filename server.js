"use strict";

/* ================================================================
   БЛОК 1. ЗАВИСИМОСТИ И ПЕРЕМЕННЫЕ ОКРУЖЕНИЯ
   Секреты ТОЛЬКО из env. Никаких токенов в коде и в HTML.
   ================================================================ */
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { Bot, InlineKeyboard, GrammyError, HttpError } = require("grammy");
const { Pool } = require("pg");

const BOT_TOKEN = process.env.BOT_TOKEN || "";
const ADMIN_ID = Number(process.env.ADMIN_ID || 0);
const APP_URL = (process.env.APP_URL || "").replace(/\/+$/, "");
const DATABASE_URL = process.env.DATABASE_URL || "";
const PORT = Number(process.env.PORT || 3000);

// Необязательно: короткое имя Mini App из BotFather (Bot Settings → Configure Mini App).
// Если задано, кнопка в канале ведёт на https://t.me/<бот>/<APP_SHORT_NAME>?startapp=ID
const APP_SHORT_NAME = process.env.APP_SHORT_NAME || "";

if (!BOT_TOKEN || !ADMIN_ID || !APP_URL) {
  console.error("Нужны переменные окружения: BOT_TOKEN, ADMIN_ID, APP_URL");
  process.exit(1);
}

const DB_FILE = path.join(process.cwd(), "db.json");
const AUTH_MAX_AGE_SEC = 3600; // initData не старше 1 часа

/* ================================================================
   БЛОК 2. ХРАНИЛИЩЕ: db.json + ОБЛАЧНАЯ КОПИЯ В SUPABASE
   Локальный файл обязателен по ТЗ, но на Render Free он стирается
   при перезапуске. Поэтому состояние дублируется в Postgres.
   ================================================================ */
const emptyDb = () => ({ giveaways: {}, seq: 1 });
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

if (pool) {
  pool.on("error", (err) => console.error("PG pool error:", err.message));
}

// Читаем локальный db.json, если он есть.
function readLocal() {
  try {
    if (fs.existsSync(DB_FILE)) {
      const raw = fs.readFileSync(DB_FILE, "utf8");
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object" && parsed.giveaways) return parsed;
    }
  } catch (e) {
    console.error("Не удалось прочитать db.json:", e.message);
  }
  return null;
}

// Автосохранение: пишем файл сразу и обновляем облако с дебаунсом.
function save() {
  try {
    fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2), "utf8");
  } catch (e) {
    console.error("Не удалось записать db.json:", e.message);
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

// Инициализация хранилища: облако важнее локального файла.
async function initStorage() {
  const local = readLocal();
  if (local) db = local;

  if (!pool) {
    console.log("DATABASE_URL не задан — работаем только на db.json (данные не переживут перезапуск).");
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
    db = res.rows[0].data;
    console.log("Состояние восстановлено из облака.");
  } else {
    save();
    console.log("Облачное хранилище создано.");
  }
}

/* ================================================================
   БЛОК 3. БОТ И ПРОВЕРКА АДМИНА
   Все админ-команды работают только при ctx.from.id === ADMIN_ID.
   ================================================================ */
const bot = new Bot(BOT_TOKEN);
let botUsername = "";

function isAdmin(ctx) {
  return !!ctx.from && ctx.from.id === ADMIN_ID;
}

async function deny(ctx) {
  await ctx.reply("Извини, эта команда только для организатора розыгрышей 🙂");
}

// Простая обёртка: проверка админа перед выполнением.
function adminOnly(handler) {
  return async (ctx) => {
    if (!isAdmin(ctx)) return deny(ctx);
    try {
      await handler(ctx);
    } catch (e) {
      console.error("Handler error:", e);
      await ctx.reply("Ой, что-то пошло не так: " + (e.message || "неизвестная ошибка")).catch(() => {});
    }
  };
}

/* ================================================================
   БЛОК 4. ПРОВЕРКА ПОДПИСИ initData (HMAC-SHA256, WebAppData)
   secret_key = HMAC_SHA256(bot_token, "WebAppData")
   hash = HMAC_SHA256(data_check_string, secret_key)
   data_check_string — все поля кроме hash, отсортированные по ключу.
   ================================================================ */
function verifyInitData(initData) {
  if (!initData || typeof initData !== "string") {
    return { ok: false, error: "no_initdata" };
  }

  let params;
  try {
    params = new URLSearchParams(initData);
  } catch (e) {
    return { ok: false, error: "bad_signature" };
  }

  const hash = params.get("hash");
  if (!hash) return { ok: false, error: "bad_signature" };

  const pairs = [];
  for (const [key, value] of params.entries()) {
    if (key === "hash") continue;
    pairs.push(key + "=" + value);
  }
  pairs.sort();
  const dataCheckString = pairs.join("\n");

  const secretKey = crypto.createHmac("sha256", "WebAppData").update(BOT_TOKEN).digest();
  const computed = crypto.createHmac("sha256", secretKey).update(dataCheckString).digest("hex");

  const a = Buffer.from(computed, "hex");
  const b = Buffer.from(hash, "hex");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { ok: false, error: "bad_signature" };
  }

  // Проверка свежести auth_date.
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
   БЛОК 5. HTTP-СЕРВЕР НА node:http + CORS ДЛЯ GITHUB PAGES
   ================================================================ */
const ALLOWED_ORIGIN_RE = /^https:\/\/[a-z0-9-]+\.github\.io$/i;

function corsHeaders(req) {
  const origin = req.headers.origin || "";
  const allow = ALLOWED_ORIGIN_RE.test(origin) ? origin : "*";
  return {
    "Access-Control-Allow-Origin": allow,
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

// Публичная витрина: НЕ отдаём реальный список и реальное число.
function publicGiveaway(g, joinedUserId) {
  const joined =
    joinedUserId != null && g.participants.some((p) => p.id === joinedUserId);
  return {
    id: g.id,
    title: g.title,
    description: g.description,
    prizes: g.prizes,
    displayCount: g.displayCount,
    createdAt: g.createdAt,
    deadline: g.deadline || null,
    status: g.status,
    winner: g.winner ? { name: g.winner.first_name, username: g.winner.username || null } : null,
    joined
  };
}

// Простейший анти-спам: не чаще 1 запроса в 1.5 сек на IP+gid.
const rateMap = new Map();
function rateLimited(key) {
  const now = Date.now();
  const last = rateMap.get(key) || 0;
  if (now - last < 1500) return true;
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

  // Healthcheck для keepalive.
  if (route === "/" || route === "/health") {
    sendJson(req, res, 200, { ok: true, service: "cancelarka", time: Date.now() });
    return;
  }

  // GET /api/giveaway?id=...
  if (route === "/api/giveaway" && req.method === "GET") {
    const id = String(url.searchParams.get("id") || "").trim();
    const g = db.giveaways[id];
    if (!g) {
      sendJson(req, res, 404, { ok: false, error: "not_found" });
      return;
    }
    sendJson(req, res, 200, { ok: true, giveaway: publicGiveaway(g, null) });
    return;
  }

  // POST /api/join { gid, initData }
  if (route === "/api/join" && req.method === "POST") {
    let payload;
    try {
      const raw = await readBody(req);
      payload = JSON.parse(raw || "{}");
    } catch (e) {
      sendJson(req, res, 400, { ok: false, error: "server_error" });
      return;
    }

    const gid = String(payload.gid || "").trim();
    const ip = (req.headers["x-forwarded-for"] || "").split(",")[0].trim() || "local";
    if (rateLimited(ip + ":" + gid)) {
      sendJson(req, res, 429, { ok: false, error: "rate_limited" });
      return;
    }

    const check = verifyInitData(payload.initData);
    if (!check.ok) {
      sendJson(req, res, 401, { ok: false, error: check.error });
      return;
    }

    const g = db.giveaways[gid];
    if (!g) {
      sendJson(req, res, 404, { ok: false, error: "not_found" });
      return;
    }
    if (g.status === "ended") {
      sendJson(req, res, 409, { ok: false, error: "closed" });
      return;
    }
    if (g.deadline && Date.now() >= g.deadline) {
      sendJson(req, res, 409, { ok: false, error: "expired" });
      return;
    }

    const u = check.user;

    // Дедупликация строго по user.id.
    if (g.participants.some((p) => p.id === u.id)) {
      sendJson(req, res, 409, { ok: false, error: "already" });
      return;
    }

    const participant = {
      id: u.id,
      first_name: u.first_name || "Без имени",
      username: u.username || null,
      joinedAt: Date.now()
    };
    g.participants.push(participant);
    save();

    sendJson(req, res, 200, {
      ok: true,
      displayCount: g.displayCount,
      joined: true
    });

    // Мгновенное уведомление админу о РЕАЛЬНОМ участии.
    const real = g.participants.length;
    const uname = participant.username ? "@" + participant.username : "без юзернейма";
    bot.api
      .sendMessage(
        ADMIN_ID,
        `Новый участник!\n\n` +
          `Розыгрыш: ${g.title}\n` +
          `Имя: ${participant.first_name}\n` +
          `Юзернейм: ${uname}\n` +
          `ID: ${participant.id}\n\n` +
          `Реально участников: ${real}\n` +
          `На витрине: ${g.displayCount}`
      )
      .catch((e) => console.error("Notify admin error:", e.message));

    return;
  }

  sendJson(req, res, 404, { ok: false, error: "not_found" });
});

/* ================================================================
   БЛОК 6. ССЫЛКИ НА MINI APP
   В личке — настоящая web_app кнопка.
   В канале — URL-кнопка на Direct Link (web_app в каналах запрещён).
   ================================================================ */
function appLink(gid) {
  return APP_URL + "/?g=" + encodeURIComponent(gid);
}

function directLink(gid) {
  const base = APP_SHORT_NAME
    ? `https://t.me/${botUsername}/${APP_SHORT_NAME}`
    : `https://t.me/${botUsername}`;
  return base + "?startapp=" + encodeURIComponent(gid);
}

function privateKeyboard(g) {
  return new InlineKeyboard().webApp(`Участвовать! (${g.displayCount}) ✨`, appLink(g.id));
}

function channelKeyboard(g) {
  return new InlineKeyboard().url(`Участвовать! (${g.displayCount}) ✨`, directLink(g.id));
}

function postText(g) {
  const prizes = g.prizes.map((p, i) => `${i + 1}. ${p}`).join("\n");
  const term = g.deadline
    ? `Итоги: ${new Date(g.deadline).toLocaleString("ru-RU", { timeZone: "Europe/Moscow" })} (МСК)`
    : "Срок: без ограничения, до команды организатора";
  return (
    `🎁 ${g.title}\n\n` +
    `${g.description}\n\n` +
    `Призы:\n${prizes}\n\n` +
    `${term}\n\n` +
    `Участников: ${g.displayCount}\n` +
    `Победитель выбирается случайно среди реально зарегистрированных.`
  );
}

/* ================================================================
   БЛОК 7. ПОШАГОВОЕ СОЗДАНИЕ РОЗЫГРЫША (/new)
   название → описание → призы → витринное число → срок в часах
   ================================================================ */
const wizard = new Map(); // adminId -> { step, draft }

function askStep(ctx, step) {
  const prompts = {
    title: "Шаг 1/5. Введи название розыгрыша:",
    description: "Шаг 2/5. Введи описание (условия, детали):",
    prizes: "Шаг 3/5. Введи призы — каждый с новой строки:",
    displayCount: "Шаг 4/5. Введи ОТОБРАЖАЕМОЕ число участников на кнопке (например 68). Реальное число хранится отдельно:",
    hours: "Шаг 5/5. Введи срок в часах (число). 0 = без срока. Для теста на 5 минут введи 0.083"
  };
  return ctx.reply(prompts[step]);
}

bot.command("new", adminOnly(async (ctx) => {
  wizard.set(ctx.from.id, { step: "title", draft: {} });
  await askStep(ctx, "title");
}));

bot.command("cancel", adminOnly(async (ctx) => {
  wizard.delete(ctx.from.id);
  await ctx.reply("Создание розыгрыша отменено.");
}));

bot.on("message:text", async (ctx, next) => {
  // Если это команда — сразу передаём дальше, мастер её не трогает.
  const text = (ctx.message && ctx.message.text ? ctx.message.text : "").trim();
  if (text.startsWith("/")) return await next();

  // Мастер доступен только админу; остальным просто передаём дальше.
  if (!isAdmin(ctx)) return await next();

  let w = null;
  try {
    w = wizard.get(ctx.from.id);
  } catch (e) {
    w = null;
  }

  // Нет активного шага — не мешаем другим обработчикам.
  if (!w) return await next();

  try {
    if (!text) return ctx.reply("Название не может быть пустым. Попробуй ещё раз:");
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
    if (!prizes.length) return ctx.reply("Нужен хотя бы один приз. Введи призы по строкам:");
    w.draft.prizes = prizes;
    w.step = "displayCount";
    return askStep(ctx, "displayCount");
  }

  if (w.step === "displayCount") {
    const n = Number(text.replace(",", "."));
    if (!Number.isFinite(n) || n < 0 || n > 100000000) {
      return ctx.reply("Нужно целое неотрицательное число, например 68. Попробуй ещё раз:");
    }
    w.draft.displayCount = Math.floor(n);
    w.step = "hours";
    return askStep(ctx, "hours");
  }

  if (w.step === "hours") {
    const h = Number(text.replace(",", "."));
    if (!Number.isFinite(h) || h < 0 || h > 8760) {
      return ctx.reply("Нужно число часов от 0 до 8760. Например 24 или 0.083 для 5 минут:");
    }
    const now = Date.now();
    const id = "g" + String(db.seq++);
    db.giveaways[id] = {
      id,
      title: w.draft.title,
      description: w.draft.description,
      prizes: w.draft.prizes,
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

    await ctx.reply(
      `Готово! Розыгрыш создан.\n\nID: ${id}\nНазвание: ${w.draft.title}\n\n` +
        `Публикация:\n/publish_channel @твой_канал — пост в канал\n/publish — пост сюда, для пересылки вручную`
    );
    return;
  }
  } catch (e) {
    console.error("Wizard error:", e);
    await ctx.reply("Ошибка на этом шаге: " + (e.message || "неизвестно") + "\nНачни заново: /new").catch(() => {});
  }
});

/* ================================================================
   БЛОК 8. ПУБЛИКАЦИЯ: /publish_channel и /publish
   ================================================================ */
function activeGiveaway() {
  const list = Object.values(db.giveaways).filter((g) => g.status === "active");
  if (!list.length) return null;
  return list.sort((a, b) => b.createdAt - a.createdAt)[0];
}

bot.command("publish_channel", adminOnly(async (ctx) => {
  const channel = ctx.match && String(ctx.match).trim();

  if (!channel) {
    return ctx.reply("Формат: /publish_channel @username_канала");
  }

  const g = activeGiveaway();

  if (!g) {
    return ctx.reply("Нет активного розыгрыша. Создай новый через /new. На сроке поставь 2 часа.");
  }

  if (!botUsername) {
    return ctx.reply("Бот ещё не определил свой username. Проверь BOT_TOKEN в Render → Environment.");
  }

  try {
    const msg = await bot.api.sendMessage(channel, postText(g), {
      reply_markup: channelKeyboard(g)
    });

    g.posts.push({
      chat_id: channel,
      message_id: msg.message_id,
      kind: "channel"
    });

    save();

    await ctx.reply(
      "Готово! Пост опубликован в канал " + channel + ".\n\n" +
      "ID розыгрыша: " + g.id + "\n" +
      "Ссылка Mini App: " + directLink(g.id)
    );
  } catch (e) {
    const reason = e.description || e.message || "неизвестная ошибка";

    await ctx.reply(
      "Не смог опубликовать пост в канал.\n\n" +
      "Причина Telegram: " + reason + "\n\n" +
      "Проверь:\n" +
      "1. Бот добавлен админом в канал.\n" +
      "2. У бота есть право Post Messages.\n" +
      "3. Username канала написан правильно, например @myneuralcreate.\n" +
      "4. APP_URL в Render правильный."
    );
  }
}));

bot.command("publish", adminOnly(async (ctx) => {
  const g = activeGiveaway();

  if (!g) {
    return ctx.reply("Нет активного розыгрыша. Создай новый через /new. На сроке поставь 2 часа.");
  }

  try {
    const msg = await ctx.reply(postText(g), {
      reply_markup: privateKeyboard(g)
    });

    g.posts.push({
      chat_id: ctx.chat.id,
      message_id: msg.message_id,
      kind: "private"
    });

    save();

    await ctx.reply(
      "Готово! Пост выше можно переслать вручную.\n\n" +
      "Для канала используй:\n" +
      "/publish_channel @myneuralcreate"
    );
  } catch (e) {
    const reason = e.description || e.message || "неизвестная ошибка";

    await ctx.reply(
      "Не смог сделать пост в личку.\n\n" +
      "Причина Telegram: " + reason + "\n\n" +
      "Чаще всего проблема в APP_URL.\n" +
      "Проверь Render → Environment → APP_URL.\n\n" +
      "Должно быть так:\n" +
      "https://твой-логин.github.io/cancelarka-app\n\n" +
      "Без слэша в конце."
    );
  }
}));

/* ================================================================
   БЛОК 9. /list — реальные участники, разбивка по 40 строк
   ================================================================ */
bot.command("list", adminOnly(async (ctx) => {
  const g = activeGiveaway() || Object.values(db.giveaways).sort((a, b) => b.createdAt - a.createdAt)[0];
  if (!g) return ctx.reply("Розыгрышей пока нет.");

  if (!g.participants.length) {
    return ctx.reply(`«${g.title}»: реальных участников пока 0.`);
  }

  const lines = g.participants.map((p, i) => {
    const uname = p.username ? "@" + p.username : "—";
    return `${i + 1}. ${p.first_name} | ${uname} | ${p.id}`;
  });

  for (let i = 0; i < lines.length; i += 40) {
    const chunk = lines.slice(i, i + 40).join("\n");
    await ctx.reply(`«${g.title}» — участники ${i + 1}–${Math.min(i + 40, lines.length)}:\n\n${chunk}`);
  }
}));

/* ================================================================
   БЛОК 10. /stats и /setcount N (с редактированием кнопки поста)
   ================================================================ */
bot.command("stats", adminOnly(async (ctx) => {
  const list = Object.values(db.giveaways).sort((a, b) => b.createdAt - a.createdAt);
  if (!list.length) return ctx.reply("Розыгрышей пока нет.");

  const text = list
    .slice(0, 10)
    .map((g) => {
      const st = g.status === "active" ? "идёт" : "завершён";
      return `• ${g.title} (${g.id})\n  реально: ${g.participants.length} | витрина: ${g.displayCount} | ${st}`;
    })
    .join("\n\n");

  await ctx.reply("Статистика:\n\n" + text);
}));

bot.command("setcount", adminOnly(async (ctx) => {
  const n = Number(String(ctx.match || "").trim());
  if (!Number.isFinite(n) || n < 0) return ctx.reply("Формат: /setcount 120");

  const g = activeGiveaway();
  if (!g) return ctx.reply("Нет активного розыгрыша.");

  g.displayCount = Math.floor(n);
  save();

  let updated = 0;
  for (const p of g.posts) {
    try {
      const kb = p.kind === "channel" ? channelKeyboard(g) : privateKeyboard(g);
      await bot.api.editMessageReplyMarkup(p.chat_id, p.message_id, { reply_markup: kb });
      updated++;
    } catch (e) {
      console.error("Edit button error:", e.message);
    }
  }

  await ctx.reply(`Витринное число: ${g.displayCount}. Обновлено кнопок: ${updated}.`);
}));

/* ================================================================
   БЛОК 11. ЗАВЕРШЕНИЕ И ВЫБОР ПОБЕДИТЕЛЯ (crypto.randomInt)
   ================================================================ */
async function finishGiveaway(g, reason) {
  if (g.status === "ended") return;
  g.status = "ended";

  if (g.participants.length > 0) {
    const idx = crypto.randomInt(0, g.participants.length);
    g.winner = g.participants[idx];
  } else {
    g.winner = null;
  }
  save();

  const total = g.participants.length;

  if (g.winner) {
    const uname = g.winner.username ? "@" + g.winner.username : "без юзернейма";
    await bot.api
      .sendMessage(
        ADMIN_ID,
        `Итоги розыгрыша «${g.title}»\nПричина: ${reason}\n\n` +
          `Победитель: ${g.winner.first_name}\nЮзернейм: ${uname}\nID: ${g.winner.id}\n\n` +
          `Реально участвовало: ${total}\nВитрина показывала: ${g.displayCount}`
      )
      .catch((e) => console.error(e.message));

    const congrats =
      `🏆 Итоги розыгрыша «${g.title}»!\n\n` +
      `Победитель: ${g.winner.first_name}` +
      (g.winner.username ? ` (@${g.winner.username})` : "") +
      `\n\nПоздравляем! Организатор свяжется с победителем лично.`;

    for (const p of g.posts.filter((x) => x.kind === "channel")) {
      await bot.api.sendMessage(p.chat_id, congrats).catch((e) => console.error(e.message));
    }
  } else {
    await bot.api
      .sendMessage(
        ADMIN_ID,
        `Розыгрыш «${g.title}» завершён (${reason}), но реальных участников не было. Победитель не выбран.`
      )
      .catch((e) => console.error(e.message));
  }
}

bot.command("end", adminOnly(async (ctx) => {
  const g = activeGiveaway();
  if (!g) return ctx.reply("Нет активного розыгрыша.");
  await finishGiveaway(g, "команда /end");
  await ctx.reply("Розыгрыш завершён. Итоги отправлены выше.");
}));

// Авто-итоги: проверка дедлайнов каждые 30 секунд.
setInterval(() => {
  const now = Date.now();
  for (const g of Object.values(db.giveaways)) {
    if (g.status === "active" && g.deadline && now >= g.deadline) {
      finishGiveaway(g, "дедлайн").catch((e) => console.error("Auto finish:", e.message));
    }
  }
}, 30000);

/* ================================================================
   БЛОК 12. /start, /help И ОБРАБОТКА ОШИБОК БОТА
   ================================================================ */
const HELP =
  "Команды организатора:\n\n" +
  "/new — создать розыгрыш пошагово\n" +
  "/cancel — отменить создание\n" +
  "/publish_channel @канал — пост в канал\n" +
  "/publish — пост сюда для пересылки\n" +
  "/list — реальные участники\n" +
  "/stats — реальное число против витрины\n" +
  "/setcount N — изменить витринное число\n" +
  "/end — завершить розыгрыш\n" +
  "/help — эта справка";
bot.command("diag", adminOnly(async (ctx) => {
  const all = Object.values(db.giveaways || {});
  const active = all.filter((g) => g.status === "active");

  let appUrlOk = false;
  try {
    const u = new URL(APP_URL);
    appUrlOk = u.protocol === "https:";
  } catch (e) {
    appUrlOk = false;
  }

  await ctx.reply(
    "Диагностика Cancelarka:\n\n" +
    "Бот: @" + (botUsername || "НЕ ОПРЕДЕЛЁН") + "\n" +
    "ADMIN_ID: " + ADMIN_ID + "\n" +
    "APP_URL: " + (APP_URL || "ПУСТО") + "\n" +
    "APP_URL правильный: " + (appUrlOk ? "да" : "НЕТ") + "\n" +
    "DATABASE_URL есть: " + (DATABASE_URL ? "да" : "нет") + "\n\n" +
    "Всего розыгрышей: " + all.length + "\n" +
    "Активных розыгрышей: " + active.length + "\n\n" +
    "Если активных 0 — /publish, /setcount и /end будут молчать/не работать.\n" +
    "Создай новый тест: /new, срок поставь 2 часа."
  );
}));
bot.command("start", async (ctx) => {
  if (isAdmin(ctx)) {
    await ctx.reply("Привет! Я бот честных розыгрышей Cancelarka.\n\n" + HELP);
  } else {
    await ctx.reply(
      "Привет! Я провожу честные розыгрыши 🎁\n\n" +
        "Чтобы участвовать, открой пост в канале организатора и нажми кнопку «Участвовать»."
    );
  }
});

bot.command("help", async (ctx) => {
  if (isAdmin(ctx)) await ctx.reply(HELP);
  else await ctx.reply("Открой розыгрыш кнопкой под постом в канале 🙂");
});

bot.catch((err) => {
  const e = err.error;
  if (e instanceof GrammyError) console.error("Grammy error:", e.description);
  else if (e instanceof HttpError) console.error("Network error:", e.message);
  else console.error("Bot error:", e);
});

/* ================================================================
   БЛОК 13. ЗАПУСК: СНАЧАЛА HTTP, ПОТОМ LONG POLLING
   bot.start() НЕ await-им — иначе HTTP-сервер не запустится.
   ================================================================ */
(async () => {
  try {
    await initStorage();
  } catch (e) {
    console.error("Storage init failed:", e.message);
  }

  server.listen(PORT, "0.0.0.0", () => {
    console.log("HTTP сервер слушает порт " + PORT);
  });

  try {
    const me = await bot.api.getMe();
    botUsername = me.username;
    console.log("Бот: @" + botUsername);
  } catch (e) {
    console.error("getMe failed:", e.message);
  }

  bot.start({
    onStart: () => console.log("Бот запущен и принимает сообщения."),
    allowed_updates: ["message", "callback_query"]
  }).catch((e) => console.error("bot.start error:", e.message));
})();

// Корректное завершение по сигналу Render.
process.on("SIGTERM", () => {
  console.log("SIGTERM: сохраняем состояние и выходим.");
  try {
    fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2), "utf8");
  } catch (e) {}
  process.exit(0);
});