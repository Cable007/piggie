
require("dotenv").config();

const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const fs = require("fs/promises");
const path = require("path");

const app = express();
const port = Number(process.env.PORT || 1000);
const DATA_DIR = path.join(__dirname, "data");
const USERS_FILE = path.join(DATA_DIR, "users.json");
const INVITES_FILE = path.join(DATA_DIR, "invites.json");

// Logging helper. Never log passwords, cookies, admin keys, or invite codes.
function log(event, details = {}) {
  console.log(`[${new Date().toISOString()}] [${event}]`, JSON.stringify(details));
}

let requestCounter = 0;

// Log every incoming request and outgoing response.
app.use((req, res, next) => {
  const requestId = `${Date.now().toString(36)}-${(++requestCounter).toString(36)}`;
  req.requestId = requestId;
  const startedAt = Date.now();

  log("HTTP IN", {
    requestId,
    method: req.method,
    path: req.path,
    ip: req.ip,
    userAgent: String(req.get("user-agent") || "").slice(0, 160)
  });

  res.on("finish", () => log("HTTP OUT", {
    requestId,
    method: req.method,
    path: req.path,
    status: res.statusCode,
    durationMs: Date.now() - startedAt
  }));

  next();
});

// Check required environment variables.
for (const key of ["SESSION_SECRET", "CLAN_NAME", "BLACKET_COOKIE", "ADMIN_KEY"]) {
  if (!process.env[key]) {
    console.error(`Missing required environment variable: ${key}`);
    process.exit(1);
  }
}

app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use(express.urlencoded({ extended: false, limit: "20kb" }));

app.use(session({
  name: "clan_dashboard_session",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.COOKIE_SECURE !== "false",
    maxAge: 1000 * 60 * 60 * 24 * 14
  }
}));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: "draft-7",
  legacyHeaders: false
});

const inviteLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: "draft-7",
  legacyHeaders: false
});

let clanCache = { at: 0, data: null };
let writeQueue = Promise.resolve();
const CLAN_CACHE_MS = 30_000;

// JSON file helpers.
async function readJson(file, fallback) {
  try {
    return JSON.parse(await fs.readFile(file, "utf8"));
  } catch (error) {
    if (error.code === "ENOENT") return fallback;
    throw error;
  }
}

async function writeJson(file, value) {
  writeQueue = writeQueue.then(async () => {
    const temp = `${file}.tmp`;
    await fs.writeFile(temp, JSON.stringify(value, null, 2), "utf8");
    await fs.rename(temp, file);
  });

  return writeQueue;
}

async function getUsers() {
  return readJson(USERS_FILE, []);
}

async function saveUsers(users) {
  return writeJson(USERS_FILE, users);
}

async function getInvites() {
  return readJson(INVITES_FILE, []);
}

async function saveInvites(invites) {
  return writeJson(INVITES_FILE, invites);
}

// Member helpers.
function memberId(member) {
  const value = member?.id ?? member?._id;
  return value == null ? null : String(value);
}

function cleanUsername(value) {
  return String(value || "").trim().replace(/^@/, "").slice(0, 32);
}

function safeUser(user) {
  return {
    id: user.id,
    username: user.username,
    active: user.active
  };
}

// Synchronize dashboard accounts with current clan membership.
async function syncMembership(members) {
  log("MEMBERSHIP SYNC START", {
    receivedMembers: members.length
  });

  const ids = new Set(members.map(memberId).filter(Boolean));
  const users = await getUsers();
  let changed = false;
  let archived = 0;
  let restored = 0;

  for (const user of users) {
    const isPresent = ids.has(user.blacketMemberId);

    if (isPresent && !user.active) {
      user.active = true;
      user.archivedAt = null;
      changed = true;
      restored++;
    } else if (!isPresent && user.active) {
      user.active = false;
      user.archivedAt = new Date().toISOString();
      changed = true;
      archived++;
    }
  }

  if (changed) {
    await saveUsers(users);
  }

  log("MEMBERSHIP SYNC COMPLETE", {
    clanMembers: members.length,
    dashboardAccounts: users.length,
    archived,
    restored,
    changed
  });
}

// Fetch clan data from Blacket.
async function fetchClan(force = false) {
  const startedAt = Date.now();

  if (!force && clanCache.data && Date.now() - clanCache.at < CLAN_CACHE_MS) {
    log("BLACKET CACHE HIT", {
      ageMs: Date.now() - clanCache.at,
      memberCount: clanCache.data.members?.length ?? null
    });

    return clanCache.data;
  }

  const clanName = process.env.CLAN_NAME;
  const url = `https://blacket.org/worker/clans/discover/name/${encodeURIComponent(clanName)}`;
  const cookie = String(process.env.BLACKET_COOKIE || "");

  const cookieNames = cookie
    .split(";")
    .map(part => part.trim().split("=", 1)[0])
    .filter(Boolean);

  log("BLACKET REQUEST START", {
    clanName,
    endpoint: "https://blacket.org/worker/clans/discover/name/[encoded clan name]",
    forcedRefresh: force,
    cookieConfigured: Boolean(cookie),
    hasBlacketToken: cookieNames.includes("blackettoken"),
    hasCloudflareClearance: cookieNames.includes("cf_clearance"),
    cookiePartNames: cookieNames,
    version: process.env.BLACKET_VERSION || "2.13.0",
    timeoutMs: 15000
  });

  let response;

  try {
    response = await fetch(url, {
      headers: {
        Cookie: cookie,
        "x-blacket-version": process.env.BLACKET_VERSION || "2.13.0",
        Referer: `https://blacket.org/clans/discover/?name=${encodeURIComponent(clanName)}`,
        Accept: "application/json"
      },
      signal: AbortSignal.timeout(15000)
    });
  } catch (error) {
    log("BLACKET NETWORK ERROR", {
      durationMs: Date.now() - startedAt,
      name: error.name,
      message: error.message,
      cause: error.cause?.code || error.cause?.message || null
    });

    throw new Error(`Blacket network request failed: ${error.name}: ${error.message}`);
  }

  log("BLACKET RESPONSE", {
    status: response.status,
    statusText: response.statusText,
    durationMs: Date.now() - startedAt,
    contentType: response.headers.get("content-type"),
    server: response.headers.get("server"),
    cfRay: response.headers.get("cf-ray"),
    cfMitigated: response.headers.get("cf-mitigated"),
    contentLength: response.headers.get("content-length"),
    finalUrl: response.url
  });

  const rawBody = await response.text();

  log("BLACKET BODY RECEIVED", {
    status: response.status,
    bytes: Buffer.byteLength(rawBody, "utf8"),
    looksLikeJson: /^[\s]*[\[{]/.test(rawBody),
    preview: /^[\s]*[\[{]/.test(rawBody)
      ? "[JSON body intentionally not logged]"
      : rawBody.replace(/\s+/g, " ").slice(0, 180)
  });

  if (!response.ok) {
    const cfRay = response.headers.get("cf-ray");

    throw new Error(
      `Blacket returned HTTP ${response.status}` +
      (cfRay ? ` (Cloudflare Ray ID ${cfRay})` : "")
    );
  }

  let body;

  try {
    body = JSON.parse(rawBody);
  } catch (error) {
    log("BLACKET JSON PARSE FAILED", {
      message: error.message,
      bodyBytes: Buffer.byteLength(rawBody, "utf8")
    });

    throw new Error("Blacket returned HTTP success but the response was not valid JSON.");
  }

  if (body?.error) {
    log("BLACKET API ERROR", {
      reason: String(body.reason || "Unknown Blacket API error").slice(0, 200)
    });

    throw new Error(body.reason || "Blacket API returned an error.");
  }

  // Find the clan in the Blacket response.
  const configuredName = String(process.env.CLAN_NAME || "").trim().toLowerCase();

  const candidates = [
    body?.clan,
    body?.data?.clan,
    body?.data,
    body,
    ...(Array.isArray(body?.clans) ? body.clans : []),
    ...(Array.isArray(body?.data?.clans) ? body.data.clans : [])
  ].filter(Boolean);

  const clan = candidates.find(item =>
    Array.isArray(item?.members) &&
    String(item?.name || "").trim().toLowerCase() === configuredName
  ) || candidates.find(item => Array.isArray(item?.members));

  if (!clan) {
    const topLevelKeys = body && typeof body === "object"
      ? Object.keys(body).join(", ")
      : typeof body;

    log("BLACKET CLAN PARSE FAILED", {
      topLevelType: Array.isArray(body) ? "array" : typeof body,
      topLevelKeys,
      candidateCount: candidates.length,
      candidateMemberArrayFlags: candidates.map(item => Array.isArray(item?.members))
    });

    throw new Error(
      `Blacket response did not contain a clan with a members list (response keys: ${topLevelKeys}).`
    );
  }

  log("BLACKET CLAN PARSED", {
    clanName: clan.name || null,
    clanIdPresent: clan.id != null,
    memberCount: clan.members.length,
    durationMs: Date.now() - startedAt
  });

  clanCache = {
    at: Date.now(),
    data: clan
  };

  await syncMembership(clan.members);

  log("BLACKET MEMBERSHIP SYNC COMPLETE", {
    memberCount: clan.members.length
  });

  return clan;
}

// Verify logged-in dashboard account.
async function requireUser(req, res, next) {
  try {
    if (!req.session.userId) {
      return res.status(401).json({ error: "Please log in." });
    }

    const clan = await fetchClan();
    const users = await getUsers();

    const user = users.find(item => item.id === req.session.userId);

    if (!user || !user.active ||
        !clan.members.some(m => memberId(m) === user.blacketMemberId)) {

      if (user && user.active) {
        user.active = false;
        user.archivedAt = new Date().toISOString();
        await saveUsers(users);
      }

      req.session.destroy(() => {});

      return res.status(403).json({
        error: "Your account is archived because you are not currently in the clan."
      });
    }

    const currentMember = clan.members.find(
      m => memberId(m) === user.blacketMemberId
    );

    const currentName = cleanUsername(currentMember.username);

    if (currentName && currentName !== user.username) {
      user.username = currentName;
      await saveUsers(users);
    }

    req.dashboardUser = user;
    next();

  } catch (error) {
    log("MEMBERSHIP CHECK FAILED", {
      requestId: req.requestId,
      error: error.message
    });

    res.status(503).json({
      error: "Could not verify clan membership right now. Please try again shortly."
    });
  }
}

// Basic connection status.
app.get("/api/status", async (req, res) => {
  try {
    const clan = await fetchClan();

    res.json({
      connected: true,
      clanName: clan.name || process.env.CLAN_NAME,
      memberCount: clan.members.length
    });

  } catch (error) {
    log("STATUS CHECK FAILED", {
      requestId: req.requestId,
      error: error.message
    });

    res.status(503).json({
      connected: false,
      error: error.message
    });
  }
});

// Admin-only diagnostics endpoint.
app.get("/api/admin/diagnostics", async (req, res) => {
  const supplied = Buffer.from(String(req.get("x-admin-key") || ""));
  const expected = Buffer.from(String(process.env.ADMIN_KEY || ""));

  if (!expected.length ||
      supplied.length !== expected.length ||
      !crypto.timingSafeEqual(supplied, expected)) {

    log("DIAGNOSTICS DENIED", {
      requestId: req.requestId,
      ip: req.ip
    });

    return res.status(403).json({
      ok: false,
      error: "Invalid admin key."
    });
  }

  log("DIAGNOSTICS START", {
    requestId: req.requestId
  });

  try {
    const clan = await fetchClan(true);

    const result = {
      ok: true,
      server: "running",
      blacket: "connected",
      clanName: clan.name || process.env.CLAN_NAME,
      memberCount: clan.members.length,
      dataDirectoryExists: await fs.access(DATA_DIR).then(() => true).catch(() => false),
      usersFileExists: await fs.access(USERS_FILE).then(() => true).catch(() => false),
      invitesFileExists: await fs.access(INVITES_FILE).then(() => true).catch(() => false)
    };

    log("DIAGNOSTICS SUCCESS", {
      requestId: req.requestId,
      ...result
    });

    res.json(result);

  } catch (error) {
    log("DIAGNOSTICS FAILED", {
      requestId: req.requestId,
      error: error.message,
      stack: error.stack?.split("\n").slice(0, 3)
    });

    res.status(503).json({
      ok: false,
      server: "running",
      blacket: "failed",
      error: error.message,
      dataDirectoryExists: await fs.access(DATA_DIR).then(() => true).catch(() => false)
    });
  }
});

// Register account.
app.post("/api/register", authLimiter, async (req, res) => {
  try {
    const username = cleanUsername(req.body.username);
    const code = String(req.body.inviteCode || "").trim();
    const password = String(req.body.password || "");

    if (!username || !code || password.length < 8 || password.length > 200) {
      return res.status(400).json({
        error: "Enter your clan username, invitation code, and a password of at least 8 characters."
      });
    }

    const clan = await fetchClan(true);

    const member = clan.members.find(
      m => cleanUsername(m.username).toLowerCase() === username.toLowerCase()
    );

    if (!member || !memberId(member)) {
      return res.status(403).json({
        error: "That username is not currently in the clan."
      });
    }

    const codeHash = crypto.createHash("sha256").update(code).digest("hex");
    const invites = await getInvites();

    const invite = invites.find(item =>
      item.codeHash === codeHash &&
      item.blacketMemberId === memberId(member) &&
      !item.usedAt
    );

    if (!invite) {
      return res.status(403).json({
        error: "That invitation code is invalid, already used, or belongs to another member."
      });
    }

    const users = await getUsers();

    if (users.some(user => user.blacketMemberId === memberId(member))) {
      return res.status(409).json({
        error: "An account already exists for this clan member. Try logging in."
      });
    }

    const user = {
      id: crypto.randomUUID(),
      blacketMemberId: memberId(member),
      username: cleanUsername(member.username),
      passwordHash: await bcrypt.hash(password, 12),
      active: true,
      createdAt: new Date().toISOString(),
      archivedAt: null
    };

    users.push(user);
    invite.usedAt = new Date().toISOString();

    await saveUsers(users);
    await saveInvites(invites);

    req.session.userId = user.id;

    log("REGISTRATION SUCCESS", {
      requestId: req.requestId,
      username: user.username
    });

    res.status(201).json({
      user: safeUser(user)
    });

  } catch (error) {
    log("REGISTRATION FAILED", {
      requestId: req.requestId,
      error: error.message,
      stack: error.stack?.split("\n").slice(0, 4)
    });

    res.status(500).json({
      error: "Registration failed. Please try again."
    });
  }
});

// Login.
app.post("/api/login", authLimiter, async (req, res) => {
  try {
    const username = cleanUsername(req.body.username);
    const password = String(req.body.password || "");

    const clan = await fetchClan(true);

    const member = clan.members.find(
      m => cleanUsername(m.username).toLowerCase() === username.toLowerCase()
    );

    if (!member || !memberId(member)) {
      return res.status(403).json({
        error: "You must currently be a member of the clan to log in."
      });
    }

    const users = await getUsers();

    const user = users.find(
      item => item.blacketMemberId === memberId(member)
    );

    if (!user || !user.active) {
      return res.status(403).json({
        error: "No active dashboard account was found. Ask the clan owner for an invitation if this is your first time."
      });
    }

    if (!(await bcrypt.compare(password, user.passwordHash))) {
      return res.status(401).json({
        error: "Incorrect password."
      });
    }

    req.session.regenerate(err => {
      if (err) {
        return res.status(500).json({
          error: "Could not start your session."
        });
      }

      req.session.userId = user.id;

      log("LOGIN SUCCESS", {
        requestId: req.requestId,
        username: user.username
      });

      res.json({
        user: safeUser(user)
      });
    });

  } catch (error) {
    log("LOGIN FAILED", {
      requestId: req.requestId,
      error: error.message,
      stack: error.stack?.split("\n").slice(0, 4)
    });

    res.status(503).json({
      error: "Could not verify clan membership right now. Please try again shortly."
    });
  }
});

// Logout and current user.
app.post("/api/logout", (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

app.get("/api/me", requireUser, (req, res) => {
  res.json({
    user: safeUser(req.dashboardUser)
  });
});

// Clan dashboard data.
app.get("/api/clan", requireUser, async (req, res) => {
  try {
    const clan = await fetchClan(true);

    res.json({
      clan: {
        id: clan.id,
        name: clan.name || process.env.CLAN_NAME,
        description: clan.description || "",
        exp: clan.exp ?? 0,
        level: clan.level ?? null,
        image: clan.image || null,
        color: clan.color || null,
        members: clan.members.map(m => ({
          id: memberId(m),
          username: m.username,
          avatar: m.avatar || null,
          color: m.color || null
        }))
      }
    });

  } catch (error) {
    log("CLAN DATA FAILED", {
      requestId: req.requestId,
      error: error.message
    });

    res.status(503).json({
      error: "Could not load clan data: " + error.message
    });
  }
});

// Create invitation.
app.post("/api/admin/invites", inviteLimiter, async (req, res) => {
  const supplied = Buffer.from(String(req.get("x-admin-key") || ""));
  const expected = Buffer.from(String(process.env.ADMIN_KEY));

  if (supplied.length !== expected.length ||
      !crypto.timingSafeEqual(supplied, expected)) {

    log("INVITE ADMIN AUTH FAILED", {
      requestId: req.requestId,
      ip: req.ip,
      suppliedKeyPresent: supplied.length > 0
    });

    return res.status(403).json({
      error: "Invalid admin key."
    });
  }

  log("INVITE REQUEST AUTHORIZED", {
    requestId: req.requestId,
    ip: req.ip
  });

  try {
    const username = cleanUsername(req.body.username);

    log("INVITE USERNAME VALIDATED", {
      requestId: req.requestId,
      usernamePresent: Boolean(username)
    });

    if (!username) {
      return res.status(400).json({
        error: "Enter a clan member username."
      });
    }

    log("INVITE FETCHING CLAN", {
      requestId: req.requestId
    });

    const clan = await fetchClan(true);

    log("INVITE CLAN AVAILABLE", {
      requestId: req.requestId,
      memberCount: clan.members.length
    });

    const member = clan.members.find(
      m => cleanUsername(m.username).toLowerCase() === username.toLowerCase()
    );

    if (!member || !memberId(member)) {
      log("INVITE MEMBER NOT FOUND", {
        requestId: req.requestId,
        username
      });

      return res.status(404).json({
        error: "That user is not currently in the clan."
      });
    }

    log("INVITE MEMBER FOUND", {
      requestId: req.requestId,
      memberIdPresent: true,
      username: cleanUsername(member.username)
    });

    const users = await getUsers();

    const existing = users.find(
      user => user.blacketMemberId === memberId(member)
    );

    if (existing) {
      if (!existing.active) {
        existing.active = true;
        existing.archivedAt = null;
        await saveUsers(users);
      }

      return res.status(409).json({
        error: "This member already has an account. Their old account has been restored; they should log in with their previous password."
      });
    }

    const code = crypto.randomBytes(18).toString("base64url");
    const invites = await getInvites();

    invites.push({
      blacketMemberId: memberId(member),
      blacketUsername: cleanUsername(member.username),
      codeHash: crypto.createHash("sha256").update(code).digest("hex"),
      createdAt: new Date().toISOString(),
      usedAt: null
    });

    log("INVITE SAVING", {
      requestId: req.requestId,
      inviteCount: invites.length
    });

    await saveInvites(invites);

    log("INVITE CREATED", {
      requestId: req.requestId,
      username: cleanUsername(member.username),
      codeGenerated: true
    });

    res.status(201).json({
      username: cleanUsername(member.username),
      inviteCode: code
    });

  } catch (error) {
    log("INVITE CREATION FAILED", {
      requestId: req.requestId,
      error: error.message,
      stack: error.stack?.split("\n").slice(0, 4)
    });

    res.status(503).json({
      error: "Could not create invitation right now."
    });
  }
});

// Serve website files.
app.use(express.static(path.join(__dirname, "public")));

app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

// Start server.
async function start() {
  log("STARTUP BEGIN", {
    nodeVersion: process.version,
    platform: process.platform,
    port,
    clanName: process.env.CLAN_NAME,
    blacketCookieConfigured: Boolean(process.env.BLACKET_COOKIE),
    adminKeyConfigured: Boolean(process.env.ADMIN_KEY),
    cookieSecure: process.env.COOKIE_SECURE !== "false"
  });

  await fs.mkdir(DATA_DIR, { recursive: true });

  log("DATA DIRECTORY READY", {
    dataDirectory: DATA_DIR
  });

  try {
    await fs.access(USERS_FILE);
  } catch {
    await fs.writeFile(USERS_FILE, "[]\n", "utf8");
  }

  try {
    await fs.access(INVITES_FILE);
  } catch {
    await fs.writeFile(INVITES_FILE, "[]\n", "utf8");
  }

  app.listen(port, () => {
    log("SERVER LISTENING", {
      port,
      environment: process.env.NODE_ENV || "development"
    });
  });
}

start().catch(error => {
  console.error("Startup failed:", error);
  process.exit(1);
});
