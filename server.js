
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

async function syncMembership(members) {
  const ids = new Set(members.map(memberId).filter(Boolean));
  const users = await getUsers();
  let changed = false;

  for (const user of users) {
    const isPresent = ids.has(user.blacketMemberId);

    if (isPresent && !user.active) {
      user.active = true;
      user.archivedAt = null;
      changed = true;
    } else if (!isPresent && user.active) {
      user.active = false;
      user.archivedAt = new Date().toISOString();
      changed = true;
    }
  }

  if (changed) await saveUsers(users);
}

async function fetchClan(force = false) {
  if (
    !force &&
    clanCache.data &&
    Date.now() - clanCache.at < CLAN_CACHE_MS
  ) {
    return clanCache.data;
  }

  const clanName = process.env.CLAN_NAME;
  const url =
    `https://blacket.org/worker/clans/discover/name/${encodeURIComponent(clanName)}`;

  const response = await fetch(url, {
    headers: {
      Cookie: process.env.BLACKET_COOKIE,
      "x-blacket-version": process.env.BLACKET_VERSION || "2.13.0",
      Referer:
        `https://blacket.org/clans/discover/?name=${encodeURIComponent(clanName)}`,
      Accept: "application/json"
    },
    signal: AbortSignal.timeout(15000)
  });

  if (!response.ok) {
    throw new Error(`Blacket returned HTTP ${response.status}`);
  }

  const body = await response.json();

  if (body?.error) {
    throw new Error(body.reason || "Blacket API returned an error.");
  }

  // Blacket's discovery endpoint can return { clans: [...] }.
  // Extract the actual clan object and its members list.
  const configuredName = String(process.env.CLAN_NAME || "")
    .trim()
    .toLowerCase();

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
  ) || candidates.find(item =>
    Array.isArray(item?.members)
  );

  if (!clan) {
    const topLevelKeys =
      body && typeof body === "object"
        ? Object.keys(body).join(", ")
        : typeof body;

    throw new Error(
      `Blacket response did not contain a clan with a members list (response keys: ${topLevelKeys}).`
    );
  }

  clanCache = {
    at: Date.now(),
    data: clan
  };

  await syncMembership(clan.members);

  return clan;
}

async function requireUser(req, res, next) {
  try {
    if (!req.session.userId) {
      return res.status(401).json({ error: "Please log in." });
    }

    const clan = await fetchClan();
    const users = await getUsers();

    const user = users.find(
      item => item.id === req.session.userId
    );

    if (
      !user ||
      !user.active ||
      !clan.members.some(
        m => memberId(m) === user.blacketMemberId
      )
    ) {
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
    console.error("Membership check failed:", error.message);

    res.status(503).json({
      error: "Could not verify clan membership right now. Please try again shortly."
    });
  }
}

app.get("/api/status", async (req, res) => {
  try {
    const clan = await fetchClan();

    res.json({
      connected: true,
      clanName: clan.name || process.env.CLAN_NAME,
      memberCount: clan.members.length
    });

  } catch (error) {
    res.status(503).json({
      connected: false,
      error: error.message
    });
  }
});

app.post("/api/register", authLimiter, async (req, res) => {
  try {
    const username = cleanUsername(req.body.username);
    const code = String(req.body.inviteCode || "").trim();
    const password = String(req.body.password || "");

    if (
      !username ||
      !code ||
      password.length < 8 ||
      password.length > 200
    ) {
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

    const codeHash = crypto.createHash("sha256")
      .update(code)
      .digest("hex");

    const invites = await getInvites();

    const invite = invites.find(
      item =>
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

    res.status(201).json({
      user: safeUser(user)
    });

  } catch (error) {
    console.error("Registration failed:", error.message);

    res.status(500).json({
      error: "Registration failed. Please try again."
    });
  }
});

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

      res.json({
        user: safeUser(user)
      });
    });

  } catch (error) {
    console.error("Login failed:", error.message);

    res.status(503).json({
      error: "Could not verify clan membership right now. Please try again shortly."
    });
  }
});

app.post("/api/logout", (req, res) =>
  req.session.destroy(() => res.json({ ok: true }))
);

app.get("/api/me", requireUser, (req, res) =>
  res.json({ user: safeUser(req.dashboardUser) })
);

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
    res.status(503).json({
      error: "Could not load clan data: " + error.message
    });
  }
});

app.post("/api/admin/invites", inviteLimiter, async (req, res) => {
  const supplied = Buffer.from(String(req.get("x-admin-key") || ""));
  const expected = Buffer.from(String(process.env.ADMIN_KEY));

  if (
    supplied.length !== expected.length ||
    !crypto.timingSafeEqual(supplied, expected)
  ) {
    return res.status(403).json({
      error: "Invalid admin key."
    });
  }

  try {
    const username = cleanUsername(req.body.username);

    if (!username) {
      return res.status(400).json({
        error: "Enter a clan member username."
      });
    }

    const clan = await fetchClan(true);

    const member = clan.members.find(
      m => cleanUsername(m.username).toLowerCase() === username.toLowerCase()
    );

    if (!member || !memberId(member)) {
      return res.status(404).json({
        error: "That user is not currently in the clan."
      });
    }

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

    await saveInvites(invites);

    res.status(201).json({
      username: cleanUsername(member.username),
      inviteCode: code
    });

  } catch (error) {
    console.error("Invite creation failed:", error.message);

    res.status(503).json({
      error: "Could not create invitation right now."
    });
  }
});

app.use(express.static(path.join(__dirname, "public")));

app.get("*", (req, res) =>
  res.sendFile(path.join(__dirname, "public", "index.html"))
);

async function start() {
  await fs.mkdir(DATA_DIR, { recursive: true });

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
    console.log(`Clan dashboard running at http://localhost:${port}`);
  });
}

start().catch(error => {
  console.error("Startup failed:", error);
  process.exit(1);
});
