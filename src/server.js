require("dotenv").config();

const crypto = require("node:crypto");
const path = require("node:path");
const fs = require("node:fs");
const multer = require("multer");
const express = require("express");
const helmet = require("helmet");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const rateLimit = require("express-rate-limit");
const { z } = require("zod");
const { PrismaClient, Role } = require("@prisma/client");

const app = express();
const prisma = new PrismaClient();
const port = Number(process.env.PORT || 3000);
const uploadRoot = path.join(__dirname, "..", "private_uploads");
fs.mkdirSync(uploadRoot, { recursive: true });
const isProduction = process.env.NODE_ENV === "production";

if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL is required");
if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  throw new Error("SESSION_SECRET must contain at least 32 characters");
}
let expectedAppOrigin = null;
if (process.env.APP_ORIGIN) {
  try {
    const parsedOrigin = new URL(process.env.APP_ORIGIN);
    if (parsedOrigin.pathname !== "/" || parsedOrigin.search || parsedOrigin.hash) throw new Error("APP_ORIGIN must contain only scheme, host and optional port");
    if (isProduction && parsedOrigin.protocol !== "https:") throw new Error("APP_ORIGIN must use HTTPS in production");
    expectedAppOrigin = parsedOrigin.origin;
  } catch (error) {
    throw new Error(`Invalid APP_ORIGIN: ${error.message}`);
  }
}
if (isProduction && !expectedAppOrigin) throw new Error("APP_ORIGIN is required in production");

const pgPool = new Pool({ connectionString: process.env.DATABASE_URL });

app.set("trust proxy", isProduction ? 1 : false);
const publicDir = path.join(__dirname, "..", "public");
const indexHtml = fs.readFileSync(path.join(publicDir, "index.html"), "utf8");
app.use((req, res, next) => {
  res.locals.cspNonce = crypto.randomBytes(18).toString("base64");
  next();
});
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      baseUri: ["'self'"],
      connectSrc: ["'self'"],
      fontSrc: ["'self'", "https:", "data:"],
      formAction: ["'self'"],
      frameAncestors: ["'none'"],
      imgSrc: ["'self'", "data:", "blob:", "https:"],
      objectSrc: ["'none'"],
      scriptSrc: ["'self'", (_req, res) => `'nonce-${res.locals.cspNonce}'`],
      scriptSrcAttr: ["'none'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      upgradeInsecureRequests: isProduction ? [] : null
    }
  }
}));
app.use(express.json({ limit: "100kb" }));
app.get(["/", "/index.html"], (_req, res) => {
  const nonce = res.locals.cspNonce;
  res.set("Cache-Control", "no-store").type("html").send(indexHtml.replace('nonce="__CSP_NONCE__"', `nonce="${nonce}"`));
});
app.use(express.static(publicDir, { index: false, maxAge: isProduction ? "1h" : 0 }));

// Same-origin only. Do not enable wildcard CORS for this cookie-authenticated API.
app.use((req, res, next) => {
  if (["POST", "PUT", "PATCH", "DELETE"].includes(req.method)) {
    const origin = req.get("origin");
    const fetchSite = req.get("sec-fetch-site");
    if (fetchSite === "cross-site" || (isProduction && origin !== expectedAppOrigin) || (origin && expectedAppOrigin && origin !== expectedAppOrigin)) {
      return res.status(403).json({ error: "Недопустимый источник запроса" });
    }
  }
  next();
});

app.use(session({
  store: new PgSession({
    pool: pgPool,
    tableName: "user_sessions",
    createTableIfMissing: true
  }),
  name: "masterflow.sid",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: isProduction,
    sameSite: "lax",
    maxAge: 1000 * 60 * 60 * 24 * 7
  }
}));

function identifyImage(filePath) {
  const fd = fs.openSync(filePath, "r");
  const header = Buffer.alloc(12);
  let bytesRead = 0;
  try { bytesRead = fs.readSync(fd, header, 0, header.length, 0); }
  finally { fs.closeSync(fd); }
  const bytes = header.subarray(0, bytesRead);
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return { mime: "image/jpeg", ext: ".jpg" };
  if (bytes.length >= 8 && bytes.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return { mime: "image/png", ext: ".png" };
  if (bytes.length >= 12 && bytes.toString("ascii", 0, 4) === "RIFF" && bytes.toString("ascii", 8, 12) === "WEBP") return { mime: "image/webp", ext: ".webp" };
  return null;
}

const photoUpload = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => {
      const dir = path.join(uploadRoot, req.user.companyId, req.params.id);
      fs.mkdirSync(dir, { recursive: true });
      cb(null, dir);
    },
    filename: (_req, _file, cb) => cb(null, crypto.randomUUID())
  }),
  limits: { fileSize: 8 * 1024 * 1024, files: 1 },
  fileFilter: (_req, file, cb) => {
    const allowed = new Set(["image/jpeg", "image/png", "image/webp"]);
    cb(allowed.has(file.mimetype) ? null : new Error("Поддерживаются только JPG, PNG и WebP"), allowed.has(file.mimetype));
  }
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { error: "Слишком много попыток. Попробуйте позже." }
});

const registerSchema = z.object({
  companyName: z.string().trim().min(2).max(120),
  name: z.string().trim().min(2).max(120),
  email: z.string().trim().email().max(254).transform(v => v.toLowerCase()),
  password: z.string().min(12).max(200),
  workMode: z.enum(["SOLO", "TEAM", "PLANNING"]).default("SOLO"),
  businessType: z.enum(["RENOVATION", "FINISHING", "ENGINEERING", "CONSTRUCTION", "OTHER"]).default("OTHER"),
  usagePurpose: z.enum(["ORDERS", "CLIENTS", "SCHEDULE", "FINANCE", "ALL"]).default("ALL"),
  teamSize: z.string().max(20).optional().or(z.literal(""))
});

const loginSchema = z.object({
  email: z.string().trim().email().max(254).transform(v => v.toLowerCase()),
  password: z.string().min(1).max(200)
});

function requireAuth(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: "Нужно войти в аккаунт" });
  next();
}

async function loadUser(req, res, next) {
  try {
    const user = await prisma.user.findFirst({
      where: { id: req.session.userId, active: true },
      select: { id: true, companyId: true, name: true, email: true, role: true }
    });
    if (!user) {
      req.session.destroy(() => {});
      return res.status(401).json({ error: "Сессия завершена. Войдите снова." });
    }
    req.user = user;
    next();
  } catch (error) { next(error); }
}

function allowRoles(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) return res.status(403).json({ error: "Недостаточно прав" });
    next();
  };
}

const withUser = [requireAuth, loadUser];

app.get("/api/health", async (_req, res) => {
  try {
    await pgPool.query("SELECT 1");
    res.set("Cache-Control", "no-store").json({ ok: true, service: "masterflow-api", database: "ready" });
  } catch (_error) {
    res.status(503).set("Cache-Control", "no-store").json({ ok: false, service: "masterflow-api", database: "unavailable" });
  }
});

app.post("/api/auth/register", authLimiter, async (req, res, next) => {
  try {
    const input = registerSchema.parse(req.body);
    const passwordHash = await bcrypt.hash(input.password, 12);
    const company = await prisma.company.create({
      data: {
        name: input.companyName,
        workMode: input.workMode,
        teamEnabled: input.workMode === "TEAM",
        businessType: input.businessType,
        usagePurpose: input.usagePurpose,
        teamSize: input.teamSize || null,
        users: {
          create: {
            name: input.name,
            email: input.email,
            passwordHash,
            role: Role.OWNER
          }
        }
      },
      include: { users: { select: { id: true, name: true, email: true, role: true } } }
    });
    const owner = company.users[0];
    req.session.regenerate(err => {
      if (err) return next(err);
      req.session.userId = owner.id;
      req.session.save(saveError => {
        if (saveError) return next(saveError);
        res.status(201).json({
          user: owner,
          company: { id: company.id, name: company.name, workMode: company.workMode, teamEnabled: company.teamEnabled, businessType: company.businessType, usagePurpose: company.usagePurpose, teamSize: company.teamSize, onboardingCompleted: company.onboardingCompleted }
        });
      });
    });
  } catch (error) {
    if (error.code === "P2002") return res.status(409).json({ error: "Аккаунт с таким email уже зарегистрирован" });
    next(error);
  }
});

app.post("/api/auth/login", authLimiter, async (req, res, next) => {
  try {
    const input = loginSchema.parse(req.body);
    const candidates = await prisma.user.findMany({
      where: { email: input.email, active: true },
      take: 5
    });
    let matched = null;
    for (const candidate of candidates) {
      if (await bcrypt.compare(input.password, candidate.passwordHash)) matched = candidate;
    }
    if (!matched) return res.status(401).json({ error: "Неверный email или пароль" });
    req.session.regenerate(err => {
      if (err) return next(err);
      req.session.userId = matched.id;
      req.session.save(saveError => {
        if (saveError) return next(saveError);
        res.json({
          user: { id: matched.id, name: matched.name, email: matched.email, role: matched.role },
          companyId: matched.companyId
        });
      });
    });
  } catch (error) { next(error); }
});

app.post("/api/auth/logout", withUser, (req, res, next) => {
  req.session.destroy(err => {
    if (err) return next(err);
    res.clearCookie("masterflow.sid");
    res.status(204).end();
  });
});

app.get("/api/me", withUser, async (req, res) => {
  const company = await prisma.company.findUnique({
    where: { id: req.user.companyId },
    select: { id: true, name: true, workMode: true, teamEnabled: true, businessType: true, usagePurpose: true, teamSize: true, onboardingCompleted: true }
  });
  res.json({ user: req.user, company });
});

const companySettingsSchema = z.object({
  teamEnabled: z.boolean().optional(),
  usagePurpose: z.enum(["ORDERS", "CLIENTS", "SCHEDULE", "FINANCE", "ALL"]).optional(),
  onboardingCompleted: z.boolean().optional()
}).refine(value => Object.keys(value).length > 0, "Нет изменений для сохранения");
app.put("/api/company/settings", withUser, allowRoles(Role.OWNER), async (req, res, next) => {
  try {
    const input = companySettingsSchema.parse(req.body);
    const company = await prisma.company.update({
      where: { id: req.user.companyId },
      data: {
        ...(input.teamEnabled !== undefined ? { teamEnabled: input.teamEnabled, workMode: input.teamEnabled ? "TEAM" : "SOLO" } : {}),
        ...(input.usagePurpose !== undefined ? { usagePurpose: input.usagePurpose } : {}),
        ...(input.onboardingCompleted !== undefined ? { onboardingCompleted: input.onboardingCompleted } : {})
      },
      select: { id: true, name: true, workMode: true, teamEnabled: true, businessType: true, usagePurpose: true, teamSize: true, onboardingCompleted: true }
    });
    res.json({ company });
  } catch (error) { next(error); }
});

// Clients and leads are separate from confirmed work orders.
const leadStatuses = ["NEW", "CONTACT_REQUIRED", "WAITING_CLIENT", "MEASUREMENT_SCHEDULED", "ESTIMATE_PREPARING", "ESTIMATE_SENT", "APPROVED", "CONVERTED", "LOST"];
const phoneDigits = value => String(value || "").replace(/\D/g, "");

app.get("/api/clients", withUser, allowRoles(Role.OWNER, Role.FOREMAN), async (req, res, next) => {
  try {
    const clients = await prisma.client.findMany({
      where: { companyId: req.user.companyId },
      orderBy: { updatedAt: "desc" },
      take: 200,
      include: { _count: { select: { leads: true, orders: true } } }
    });
    res.json({ clients });
  } catch (error) { next(error); }
});

const clientCreateSchema = z.object({
  name: z.string().trim().min(2).max(160),
  phone: z.string().trim().min(5).max(40).refine(value => phoneDigits(value).length >= 5, "Укажите корректный телефон"),
  email: z.string().trim().email().max(254).optional().or(z.literal("")),
  notes: z.string().trim().max(5000).optional()
});

app.post("/api/clients", withUser, allowRoles(Role.OWNER, Role.FOREMAN), async (req, res, next) => {
  try {
    const input = clientCreateSchema.parse(req.body);
    const normalized = phoneDigits(input.phone);
    const client = await prisma.client.create({ data: {
      companyId: req.user.companyId,
      name: input.name,
      phone: input.phone,
      phoneNormalized: normalized,
      email: input.email || null,
      notes: input.notes || null
    }, include: { _count: { select: { leads: true, orders: true } } } });
    res.status(201).json({ client });
  } catch (error) {
    if (error.code === "P2002") return res.status(409).json({ error: "Клиент с таким телефоном уже существует" });
    next(error);
  }
});

const clientPatchSchema = z.object({
  name: z.string().trim().min(2).max(160).optional(),
  phone: z.string().trim().min(5).max(40).optional(),
  email: z.string().trim().email().max(254).nullable().optional(),
  notes: z.string().trim().max(5000).nullable().optional()
}).refine(value => Object.keys(value).length > 0, { message: "Укажите хотя бы одно поле" });

app.patch("/api/clients/:id", withUser, allowRoles(Role.OWNER, Role.FOREMAN), async (req, res, next) => {
  try {
    const input = clientPatchSchema.parse(req.body);
    const current = await prisma.client.findFirst({ where: { id: req.params.id, companyId: req.user.companyId } });
    if (!current) return res.status(404).json({ error: "Клиент не найден" });
    const data = { ...input };
    if (input.phone !== undefined) {
      const normalized = phoneDigits(input.phone);
      if (normalized.length < 5) return res.status(400).json({ error: "Укажите корректный телефон" });
      data.phoneNormalized = normalized;
    }
    const client = await prisma.client.update({ where: { id: current.id }, data });
    res.json({ client });
  } catch (error) {
    if (error.code === "P2002") return res.status(409).json({ error: "Клиент с таким телефоном уже существует" });
    next(error);
  }
});

app.get("/api/clients/:id/history", withUser, allowRoles(Role.OWNER, Role.FOREMAN), async (req, res, next) => {
  try {
    const client = await prisma.client.findFirst({
      where: { id: req.params.id, companyId: req.user.companyId },
      include: {
        leads: {
          orderBy: { updatedAt: "desc" },
          include: {
            estimates: { orderBy: { version: "desc" } },
            events: { orderBy: { eventAt: "asc" } },
            order: { select: { id: true, status: true } }
          }
        },
        orders: {
          orderBy: { updatedAt: "desc" },
          include: {
            estimates: { orderBy: { version: "desc" } },
            ...(req.user.role === Role.OWNER ? {
              payments: { orderBy: { paidAt: "desc" } },
              expenses: { orderBy: { spentAt: "desc" } }
            } : {}),
            events: { orderBy: { eventAt: "asc" } },
            tasks: { orderBy: { createdAt: "desc" }, include: { assignee: { select: { name: true } } } },
            workLogs: { orderBy: { createdAt: "desc" }, include: { author: { select: { name: true } } } }
          }
        }
      }
    });
    if (!client) return res.status(404).json({ error: "Клиент не найден" });
    if (req.user.role !== Role.OWNER) {
      client.orders = client.orders.map(({ totalCost, estimates, ...order }) => ({
        ...order,
        estimates: estimates.map(({ total, unitPrice, ...estimate }) => estimate)
      }));
      client.leads = client.leads.map(({ estimates, ...lead }) => ({
        ...lead,
        estimates: estimates.map(({ total, unitPrice, ...estimate }) => estimate)
      }));
      return res.json({ client });
    }
    const orderFinancials = client.orders.map(order => {
      const contract = Number(order.totalCost || 0);
      const paid = order.payments.reduce((sum, payment) => sum + Number(payment.amount || 0), 0);
      const expenses = order.expenses.reduce((sum, expense) => sum + Number(expense.amount || 0), 0);
      return { contract, paid, expenses, debt: Math.max(contract - paid, 0), status: order.status };
    });
    const financialSummary = orderFinancials.reduce((sum, item) => ({
      contract: sum.contract + item.contract,
      paid: sum.paid + item.paid,
      expenses: sum.expenses + item.expenses,
      debt: sum.debt + item.debt,
      completedOrders: sum.completedOrders + (item.status === "COMPLETED" ? 1 : 0),
      orderCount: sum.orderCount + 1
    }), { contract: 0, paid: 0, expenses: 0, debt: 0, completedOrders: 0, orderCount: 0 });
    financialSummary.margin = financialSummary.contract - financialSummary.expenses;
    financialSummary.netCash = financialSummary.paid - financialSummary.expenses;
    res.json({ client, financialSummary });
  } catch (error) { next(error); }
});

app.get("/api/leads", withUser, allowRoles(Role.OWNER, Role.FOREMAN), async (req, res, next) => {
  try {
    const status = req.query.status && leadStatuses.includes(String(req.query.status)) ? String(req.query.status) : undefined;
    const leads = await prisma.lead.findMany({
      where: { companyId: req.user.companyId, ...(status ? { status } : {}) },
      orderBy: { updatedAt: "desc" },
      include: { client: { select: { id: true, name: true, phone: true, email: true } } }
    });
    res.json({ leads });
  } catch (error) { next(error); }
});

const leadCreateSchema = z.object({
  clientName: z.string().trim().min(2).max(160),
  phone: z.string().trim().min(5).max(40).refine(value => phoneDigits(value).length >= 5, "Укажите корректный телефон"),
  service: z.string().trim().min(2).max(200),
  source: z.string().trim().max(80).optional(),
  description: z.string().trim().max(5000).optional(),
  address: z.string().trim().max(300).optional(),
  area: z.string().trim().max(80).optional()
});

app.post("/api/leads", withUser, allowRoles(Role.OWNER, Role.FOREMAN), async (req, res, next) => {
  try {
    const input = leadCreateSchema.parse(req.body);
    const normalized = phoneDigits(input.phone);
    const result = await prisma.$transaction(async tx => {
      const client = await tx.client.upsert({
        where: { companyId_phoneNormalized: { companyId: req.user.companyId, phoneNormalized: normalized } },
        update: {},
        create: {
          companyId: req.user.companyId,
          name: input.clientName,
          phone: input.phone,
          phoneNormalized: normalized
        }
      });
      const lead = await tx.lead.create({ data: {
        companyId: req.user.companyId,
        clientId: client.id,
        service: input.service,
        source: input.source || null,
        description: input.description || null,
        address: input.address || null,
        area: input.area || null
      }, include: { client: { select: { id: true, name: true, phone: true, email: true } } } });
      return { client, lead };
    });
    res.status(201).json(result);
  } catch (error) { next(error); }
});

app.get("/api/leads/:id", withUser, allowRoles(Role.OWNER, Role.FOREMAN), async (req, res, next) => {
  try {
    const lead = await prisma.lead.findFirst({
      where: { id: req.params.id, companyId: req.user.companyId },
      include: { client: true }
    });
    if (!lead) return res.status(404).json({ error: "Обращение не найдено" });
    res.json({ lead });
  } catch (error) { next(error); }
});

const leadPatchSchema = z.object({
  status: z.enum(leadStatuses).optional(),
  service: z.string().trim().min(2).max(200).optional(),
  description: z.string().trim().max(5000).nullable().optional(),
  address: z.string().trim().max(300).nullable().optional(),
  area: z.string().trim().max(80).nullable().optional(),
  nextActionAt: z.string().datetime().nullable().optional(),
  lostReason: z.string().trim().max(300).nullable().optional()
}).refine(value => Object.keys(value).length > 0, { message: "Укажите хотя бы одно поле" });

app.patch("/api/leads/:id", withUser, allowRoles(Role.OWNER, Role.FOREMAN), async (req, res, next) => {
  try {
    const input = leadPatchSchema.parse(req.body);
    const current = await prisma.lead.findFirst({ where: { id: req.params.id, companyId: req.user.companyId } });
    if (!current) return res.status(404).json({ error: "Обращение не найдено" });
    if (current.status === "LOST" || current.status === "APPROVED" || current.status === "CONVERTED") {
      return res.status(409).json({ error: "Это обращение уже закрыто или согласовано. Создайте новое обращение для нового запроса." });
    }
    if (input.status === "APPROVED") {
      return res.status(409).json({ error: "Сначала согласуйте последнюю версию сметы отдельным действием." });
    }
    if (input.status === "CONVERTED") {
      return res.status(409).json({ error: "Создайте заказ через действие «Создать заказ» после согласования сметы." });
    }
    if (input.status === "LOST" && !input.lostReason) {
      return res.status(400).json({ error: "Укажите причину закрытия обращения" });
    }
    const data = { ...input };
    if (data.nextActionAt !== undefined) data.nextActionAt = data.nextActionAt ? new Date(data.nextActionAt) : null;
    const lead = await prisma.lead.update({
      where: { id: current.id }, data,
      include: { client: { select: { id: true, name: true, phone: true, email: true } } }
    });
    res.json({ lead });
  } catch (error) { next(error); }
});

const leadApprovalSchema = z.object({ method: z.literal("VERBAL"), agreedAmount: z.number().nonnegative().max(100000000).optional() });
app.post("/api/leads/:id/approve", withUser, allowRoles(Role.OWNER, Role.FOREMAN), async (req, res, next) => {
  try {
    leadApprovalSchema.parse(req.body || {});
    const current = await prisma.lead.findFirst({ where: { id: req.params.id, companyId: req.user.companyId } });
    if (!current) return res.status(404).json({ error: "Обращение не найдено" });
    if (["LOST", "CONVERTED"].includes(current.status)) return res.status(409).json({ error: "Закрытое обращение нельзя согласовать" });
    if (current.status === "APPROVED") return res.json({ lead: current, alreadyApproved: true });
    const lead = await prisma.lead.update({
      where: { id: current.id },
      data: { status: "APPROVED", approvalMethod: "VERBAL", approvedAt: new Date(), agreedAmount: req.body.agreedAmount ?? null },
      include: { client: { select: { id: true, name: true, phone: true, email: true } } }
    });
    res.json({ lead, alreadyApproved: false });
  } catch (error) { next(error); }
});

// Convert an explicitly approved lead into exactly one work order.
// The unique Order.leadId constraint protects against duplicate conversion.
const leadConvertSchema = z.object({
  startDate: z.string().datetime().nullable().optional(),
  endDate: z.string().datetime().nullable().optional(),
  assigneeId: z.string().nullable().optional()
});

app.post("/api/leads/:id/convert", withUser, allowRoles(Role.OWNER, Role.FOREMAN), async (req, res, next) => {
  try {
    const input = leadConvertSchema.parse(req.body || {});
    const current = await prisma.lead.findFirst({
      where: { id: req.params.id, companyId: req.user.companyId },
      include: { client: true }
    });
    if (!current) return res.status(404).json({ error: "Обращение не найдено" });

    const existing = await prisma.order.findFirst({
      where: { companyId: req.user.companyId, leadId: current.id },
      include: { client: true, estimates: true }
    });
    if (existing) return res.json({ order: existing, alreadyConverted: true });

    if (current.status !== "APPROVED") {
      return res.status(409).json({ error: "Сначала отметьте, что клиент согласовал работы" });
    }
    if (input.assigneeId) {
      const teammate = await prisma.user.findFirst({
        where: { id: input.assigneeId, companyId: req.user.companyId, active: true, role: { in: [Role.FOREMAN, Role.MASTER] } }
      });
      if (!teammate) return res.status(400).json({ error: "Исполнитель не найден в вашей компании" });
    }

    const order = await prisma.$transaction(async tx => {
      const approvedEstimate = current.approvalMethod === "VERBAL" ? null : await tx.estimate.findFirst({
        where: { companyId: req.user.companyId, leadId: current.id, status: "APPROVED" },
        orderBy: { version: "desc" }
      });
      if (current.approvalMethod !== "VERBAL" && !approvedEstimate) {
        throw Object.assign(new Error("Для конвертации требуется согласованная смета или зафиксированное устное согласование"), { status: 409 });
      }
      const leadEstimates = approvedEstimate ? await tx.estimate.findMany({
        where: { companyId: req.user.companyId, leadId: current.id, version: approvedEstimate.version }
      }) : [];
      const estimateTotal = approvedEstimate
        ? leadEstimates.reduce((sum, item) => sum + Number(item.total), 0)
        : Number(current.agreedAmount || 0);
      const created = await tx.order.create({
        data: {
          companyId: req.user.companyId,
          clientId: current.clientId,
          leadId: current.id,
          clientName: current.client.name,
          phone: current.client.phone,
          service: current.service,
          address: current.address,
          area: current.area,
          comment: current.description,
          totalCost: estimateTotal,
          status: "NEW",
          assigneeId: input.assigneeId || null,
          startDate: input.startDate ? new Date(input.startDate) : null,
          endDate: input.endDate ? new Date(input.endDate) : null
        }
      });
      if (leadEstimates.length) {
        await tx.estimate.updateMany({
          where: { companyId: req.user.companyId, leadId: current.id, version: approvedEstimate.version },
          data: { orderId: created.id }
        });
      }
      await tx.lead.update({
        where: { id: current.id },
        data: { status: "CONVERTED", convertedAt: new Date() }
      });
      return tx.order.findUnique({
        where: { id: created.id },
        include: { client: true, estimates: true, assignee: { select: { id: true, name: true } } }
      });
    });
    res.status(201).json({ order, alreadyConverted: false });
  } catch (error) {
    if (error.code === "P2002") {
      const existing = await prisma.order.findFirst({
        where: { companyId: req.user.companyId, leadId: req.params.id },
        include: { client: true, estimates: true }
      });
      if (existing) return res.json({ order: existing, alreadyConverted: true });
    }
    next(error);
  }
});

// Every query is scoped to the signed-in user's company.
// Masters receive only orders assigned to their own user ID.
app.get("/api/orders", withUser, async (req, res, next) => {
  try {
    const where = { companyId: req.user.companyId };
    if (req.user.role === Role.MASTER) where.assigneeId = req.user.id;
    const orders = await prisma.order.findMany({
      where,
      orderBy: { updatedAt: "desc" },
      include: { assignee: { select: { id: true, name: true } } }
    });
    if (req.user.role !== Role.OWNER) {
      res.json({ orders: orders.map(({ totalCost, ...order }) => order) });
      return;
    }
    res.json({ orders });
  } catch (error) { next(error); }
});

const orderSchema = z.object({
  confirmed: z.literal(true, { error: "Подтвердите, что заказ уже согласован с клиентом" }),
  clientName: z.string().trim().min(2).max(160),
  phone: z.string().trim().min(5).max(40).refine(value => phoneDigits(value).length >= 5, "Укажите корректный телефон"),
  service: z.string().trim().min(2).max(160),
  area: z.string().trim().max(80).optional(),
  address: z.string().trim().max(300).optional(),
  comment: z.string().trim().max(5000).optional(),
  assigneeId: z.string().optional().nullable(),
  status: z.enum(["NEW", "IN_PROGRESS", "WAITING", "COMPLETED"]).optional(),
  startDate: z.string().datetime().optional().nullable(),
  endDate: z.string().datetime().optional().nullable()
});

app.post("/api/orders", withUser, allowRoles(Role.OWNER, Role.FOREMAN), async (req, res, next) => {
  try {
    const { confirmed: _confirmed, ...input } = orderSchema.parse(req.body);
    if (input.assigneeId) {
      const employee = await prisma.user.findFirst({
        where: { id: input.assigneeId, companyId: req.user.companyId, active: true, role: { in: [Role.FOREMAN, Role.MASTER] } }
      });
      if (!employee) return res.status(400).json({ error: "Сотрудник не найден в вашей компании" });
    }
    const createData = { ...input, companyId: req.user.companyId };
    if (createData.startDate !== undefined) createData.startDate = createData.startDate ? new Date(createData.startDate) : null;
    if (createData.endDate !== undefined) createData.endDate = createData.endDate ? new Date(createData.endDate) : null;
    const normalized = phoneDigits(input.phone);
    const order = await prisma.$transaction(async tx => {
      const client = await tx.client.upsert({
        where: { companyId_phoneNormalized: { companyId: req.user.companyId, phoneNormalized: normalized } },
        update: {},
        create: { companyId: req.user.companyId, name: input.clientName, phone: input.phone, phoneNormalized: normalized }
      });
      return tx.order.create({ data: { ...createData, clientId: client.id, clientName: client.name, phone: client.phone } });
    });
    res.status(201).json({ order });
  } catch (error) { next(error); }
});

// Detailed order record: master sees operational fields only; financial data stays owner-only.
app.get("/api/orders/:id", withUser, async (req, res, next) => {
  try {
    const where = { id: req.params.id, companyId: req.user.companyId };
    if (req.user.role === Role.MASTER) where.assigneeId = req.user.id;
    const order = await prisma.order.findFirst({
      where,
      include: {
        assignee: { select: { id: true, name: true } },
        events: { orderBy: { eventAt: "asc" } },
        tasks: { orderBy: [{ status: "asc" }, { dueAt: "asc" }], include: { assignee: { select: { id: true, name: true } } } },
        workLogs: { orderBy: { createdAt: "desc" }, include: { author: { select: { id: true, name: true } } } },
        ...(req.user.role === Role.MASTER ? {} : { estimates: { orderBy: { createdAt: "desc" } } }),
        ...(req.user.role === Role.OWNER ? { payments: { orderBy: { paidAt: "desc" } }, expenses: { orderBy: { spentAt: "desc" } } } : {})
      }
    });
    if (!order) return res.status(404).json({ error: "Заказ не найден" });
    if (req.user.role !== Role.OWNER) {
      const { totalCost, ...safeOrder } = order;
      return res.json({ order: safeOrder });
    }
    res.json({ order });
  } catch (error) { next(error); }
});

app.patch("/api/orders/:id", withUser, async (req, res, next) => {
  try {
    const current = await prisma.order.findFirst({
      where: { id: req.params.id, companyId: req.user.companyId, ...(req.user.role === Role.MASTER ? { assigneeId: req.user.id } : {}) }
    });
    if (!current) return res.status(404).json({ error: "Заказ не найден" });
    const schema = req.user.role === Role.MASTER
      ? z.object({ status: z.enum(["IN_PROGRESS", "WAITING", "COMPLETED"]), comment: z.string().max(5000).optional() })
      : z.object({
          status: z.enum(["NEW", "IN_PROGRESS", "WAITING", "COMPLETED", "CANCELLED"]).optional(),
          comment: z.string().max(5000).optional(),
          cancelReason: z.string().trim().min(2).max(500).optional(),
          startDate: z.string().datetime().nullable().optional(),
          endDate: z.string().datetime().nullable().optional(),
          assigneeId: z.string().nullable().optional()
        }).refine(value => value.status !== "CANCELLED" || Boolean(value.cancelReason), { message: "Укажите причину отмены", path: ["cancelReason"] });
    const input = schema.parse(req.body);
    if (current.status === "CANCELLED") return res.status(409).json({ error: "Отменённый заказ закрыт и не может быть возобновлён. Создайте новый заказ при повторном обращении." });
    if (input.assigneeId) {
      const teammate = await prisma.user.findFirst({ where: { id: input.assigneeId, companyId: req.user.companyId, active: true, role: { in: [Role.FOREMAN, Role.MASTER] } } });
      if (!teammate) return res.status(400).json({ error: "Сотрудник не найден в компании" });
    }
    const data = { ...input };
    if (data.startDate !== undefined) data.startDate = data.startDate ? new Date(data.startDate) : null;
    if (data.endDate !== undefined) data.endDate = data.endDate ? new Date(data.endDate) : null;
    if (data.status === "CANCELLED") data.cancelledAt = new Date();
    const order = await prisma.order.update({ where: { id: current.id }, data });
    if (req.user.role !== Role.OWNER) {
      const { totalCost, ...safeOrder } = order;
      res.json({ order: safeOrder });
      return;
    }
    res.json({ order });
  } catch (error) { next(error); }
});


const taskCreateSchema = z.object({
  title: z.string().trim().min(2).max(180),
  description: z.string().max(2000).optional(),
  assigneeId: z.string().nullable().optional(),
  dueAt: z.string().datetime().nullable().optional(),
  priority: z.enum(["LOW", "NORMAL", "HIGH"]).optional()
});
app.post("/api/orders/:id/tasks", withUser, allowRoles(Role.OWNER, Role.FOREMAN), async (req, res, next) => {
  try {
    const input = taskCreateSchema.parse(req.body);
    const order = await prisma.order.findFirst({ where: { id: req.params.id, companyId: req.user.companyId } });
    if (!order) return res.status(404).json({ error: "Заказ не найден" });
    if (order.status === "CANCELLED") return res.status(409).json({ error: "Нельзя добавлять задачи к отменённому заказу" });
    if (input.assigneeId) {
      const member = await prisma.user.findFirst({ where: { id: input.assigneeId, companyId: req.user.companyId, active: true, role: { in: [Role.FOREMAN, Role.MASTER] } } });
      if (!member) return res.status(400).json({ error: "Исполнитель не найден в команде" });
    }
    const task = await prisma.workTask.create({ data: { ...input, dueAt: input.dueAt ? new Date(input.dueAt) : null, companyId: req.user.companyId, orderId: order.id }, include: { assignee: { select: { id: true, name: true } } } });
    if (task.assigneeId) await prisma.notification.create({ data: { companyId: req.user.companyId, userId: task.assigneeId, type: "TASK_ASSIGNED", title: "Новая задача", body: `${task.title} · ${order.clientName}`, link: `/orders/${order.id}` } });
    res.status(201).json({ task });
  } catch (error) { next(error); }
});
app.patch("/api/orders/:id/tasks/:taskId", withUser, async (req, res, next) => {
  try {
    const order = await prisma.order.findFirst({ where: { id: req.params.id, companyId: req.user.companyId, ...(req.user.role === Role.MASTER ? { assigneeId: req.user.id } : {}) } });
    if (!order) return res.status(404).json({ error: "Заказ не найден" });
    if (order.status === "CANCELLED") return res.status(409).json({ error: "Нельзя менять задачи отменённого заказа" });
    const task = await prisma.workTask.findFirst({ where: { id: req.params.taskId, orderId: order.id, companyId: req.user.companyId, ...(req.user.role === Role.MASTER ? { assigneeId: req.user.id } : {}) } });
    if (!task) return res.status(404).json({ error: "Задача не найдена" });
    const schema = req.user.role === Role.MASTER
      ? z.object({ status: z.enum(["TODO", "DOING", "DONE", "BLOCKED"]) })
      : z.object({ status: z.enum(["TODO", "DOING", "DONE", "BLOCKED"]).optional(), assigneeId: z.string().nullable().optional(), dueAt: z.string().datetime().nullable().optional(), priority: z.enum(["LOW", "NORMAL", "HIGH"]).optional() });
    const input = schema.parse(req.body), data = { ...input };
    if (data.assigneeId) {
      const member = await prisma.user.findFirst({ where: { id: data.assigneeId, companyId: req.user.companyId, active: true, role: { in: [Role.FOREMAN, Role.MASTER] } } });
      if (!member) return res.status(400).json({ error: "Исполнитель не найден в команде" });
    }
    if (data.dueAt !== undefined) data.dueAt = data.dueAt ? new Date(data.dueAt) : null;
    if (data.status) data.completedAt = data.status === "DONE" ? new Date() : null;
    const updated = await prisma.workTask.update({ where: { id: task.id }, data, include: { assignee: { select: { id: true, name: true } } } });
    res.json({ task: updated });
  } catch (error) { next(error); }
});

app.post("/api/orders/:id/photos", withUser, async (req, res, next) => {
  try {
    const order = await prisma.order.findFirst({ where: { id: req.params.id, companyId: req.user.companyId, ...(req.user.role === Role.MASTER ? { assigneeId: req.user.id } : {}) } });
    if (!order) return res.status(404).json({ error: "Заказ не найден" });
    photoUpload.single("photo")(req, res, async error => {
      if (error) return res.status(error.code === "LIMIT_FILE_SIZE" ? 413 : 400).json({ error: error.message || "Не удалось загрузить фото" });
      if (!req.file) return res.status(400).json({ error: "Выберите фотографию" });
      try {
        const image = identifyImage(req.file.path);
        if (!image || image.mime !== req.file.mimetype) {
          await fs.promises.unlink(req.file.path).catch(() => {});
          return res.status(400).json({ error: "Файл не является корректным JPG, PNG или WebP" });
        }
        const filename = `${path.parse(req.file.filename).name}${image.ext}`;
        await fs.promises.rename(req.file.path, path.join(path.dirname(req.file.path), filename));
        res.status(201).json({ photoUrl: `/api/orders/${encodeURIComponent(order.id)}/photos/${encodeURIComponent(filename)}` });
      } catch (uploadError) { next(uploadError); }
    });
  } catch (error) { next(error); }
});
app.get("/api/orders/:id/photos/:filename", withUser, async (req, res, next) => {
  try {
    const order = await prisma.order.findFirst({ where: { id: req.params.id, companyId: req.user.companyId, ...(req.user.role === Role.MASTER ? { assigneeId: req.user.id } : {}) } });
    if (!order || path.basename(req.params.filename) !== req.params.filename) return res.status(404).end();
    const file = path.join(uploadRoot, req.user.companyId, order.id, req.params.filename);
    if (!fs.existsSync(file)) return res.status(404).end();
    res.type(path.extname(file)).set("Cache-Control", "private, max-age=3600").sendFile(file);
  } catch (error) { next(error); }
});

const workLogSchema = z.object({
  note: z.string().trim().min(2).max(3000),
  photoUrl: z.string().max(2000).refine(v => !v || v.startsWith("https://") || v.startsWith("/api/orders/"), "Недопустимая ссылка на фото").optional().or(z.literal(""))
});
app.post("/api/orders/:id/work-logs", withUser, async (req, res, next) => {
  try {
    const input = workLogSchema.parse(req.body);
    const order = await prisma.order.findFirst({ where: { id: req.params.id, companyId: req.user.companyId, ...(req.user.role === Role.MASTER ? { assigneeId: req.user.id } : {}) } });
    if (!order) return res.status(404).json({ error: "Заказ не найден" });
    const log = await prisma.workLog.create({ data: { ...input, photoUrl: input.photoUrl || null, companyId: req.user.companyId, orderId: order.id, authorId: req.user.id }, include: { author: { select: { id: true, name: true } } } });
    res.status(201).json({ log });
  } catch (error) { next(error); }
});

const estimateSchema = z.object({
  work: z.string().trim().min(2).max(200),
  quantity: z.number().positive().max(1000000),
  unitPrice: z.number().nonnegative().max(100000000)
});

const leadEstimateStatusSchema = z.object({ status: z.enum(["SENT", "APPROVED"]) });
app.get("/api/leads/:id/estimates", withUser, allowRoles(Role.OWNER, Role.FOREMAN), async (req, res, next) => {
  try {
    const lead = await prisma.lead.findFirst({ where: { id: req.params.id, companyId: req.user.companyId } });
    if (!lead) return res.status(404).json({ error: "Обращение не найдено" });
    const estimates = await prisma.estimate.findMany({
      where: { companyId: req.user.companyId, leadId: lead.id },
      orderBy: [{ version: "desc" }, { createdAt: "asc" }]
    });
    const versions = [...new Set(estimates.map(x => x.version))];
    res.json({ estimates, versions: versions.map(version => ({
      version, status: estimates.find(x => x.version === version)?.status || "DRAFT",
      items: estimates.filter(x => x.version === version),
      total: estimates.filter(x => x.version === version).reduce((sum, x) => sum + Number(x.total), 0)
    })) });
  } catch (error) { next(error); }
});
app.post("/api/leads/:id/estimates", withUser, allowRoles(Role.OWNER, Role.FOREMAN), async (req, res, next) => {
  try {
    const input = estimateSchema.parse(req.body);
    const lead = await prisma.lead.findFirst({ where: { id: req.params.id, companyId: req.user.companyId } });
    if (!lead) return res.status(404).json({ error: "Обращение не найдено" });
    if (["CONVERTED", "LOST", "APPROVED"].includes(lead.status)) return res.status(409).json({ error: "Нельзя менять смету согласованного или закрытого обращения. Для новой сметы создайте новую версию." });
    const latest = await prisma.estimate.findFirst({
      where: { companyId: req.user.companyId, leadId: lead.id },
      orderBy: { version: "desc" }
    });
    if (latest?.status === "APPROVED" && lead.estimateVersion <= latest.version) return res.status(409).json({ error: "Смета уже согласована. Создайте новую версию для изменений." });
    const version = Math.max(lead.estimateVersion || 1, latest?.version || 1);
    const estimate = await prisma.estimate.create({
      data: { ...input, total: input.quantity * input.unitPrice, leadId: lead.id, companyId: req.user.companyId, version, status: "DRAFT" }
    });
    await prisma.lead.update({ where: { id: lead.id }, data: { status: "ESTIMATE_PREPARING" } });
    res.status(201).json({ estimate });
  } catch (error) { next(error); }
});
app.post("/api/leads/:id/estimates/new-version", withUser, allowRoles(Role.OWNER, Role.FOREMAN), async (req, res, next) => {
  try {
    const lead = await prisma.lead.findFirst({ where: { id: req.params.id, companyId: req.user.companyId } });
    if (!lead) return res.status(404).json({ error: "Обращение не найдено" });
    if (["LOST", "CONVERTED"].includes(lead.status)) return res.status(409).json({ error: "Нельзя менять смету закрытого обращения" });
    const latest = await prisma.estimate.findFirst({ where: { companyId: req.user.companyId, leadId: lead.id }, orderBy: { version: "desc" } });
    if (!latest || latest.status !== "APPROVED") return res.status(409).json({ error: "Новую версию можно создать после согласования предыдущей сметы" });
    if ((lead.estimateVersion || 0) > latest.version) return res.status(409).json({ error: "Новая версия уже открыта. Добавьте в неё хотя бы одну позицию." });
    const nextVersion = latest.version + 1;
    await prisma.lead.update({
      where: { id: lead.id },
      data: { estimateVersion: nextVersion, status: "ESTIMATE_PREPARING", approvalMethod: null, approvedAt: null, agreedAmount: null }
    });
    res.status(201).json({ version: nextVersion });
  } catch (error) { next(error); }
});
app.patch("/api/leads/:id/estimates/status", withUser, allowRoles(Role.OWNER, Role.FOREMAN), async (req, res, next) => {
  try {
    const { status } = leadEstimateStatusSchema.parse(req.body);
    const lead = await prisma.lead.findFirst({ where: { id: req.params.id, companyId: req.user.companyId } });
    if (!lead) return res.status(404).json({ error: "Обращение не найдено" });
    if (["LOST", "CONVERTED"].includes(lead.status)) return res.status(409).json({ error: "Нельзя менять смету закрытого обращения" });
    const latest = await prisma.estimate.findFirst({ where: { companyId: req.user.companyId, leadId: lead.id }, orderBy: { version: "desc" } });
    if (!latest) return res.status(409).json({ error: "Сначала добавьте позиции сметы" });
    if (status === "SENT" && latest.status !== "DRAFT") return res.status(409).json({ error: "Отправить можно только черновик последней версии сметы" });
    if (status === "APPROVED" && latest.status !== "SENT") return res.status(409).json({ error: "Согласовать можно только отправленную смету" });
    await prisma.estimate.updateMany({
      where: { companyId: req.user.companyId, leadId: lead.id, version: latest.version },
      data: { status, ...(status === "SENT" ? { sentAt: new Date() } : { approvedAt: new Date() }) }
    });
    if (status === "SENT") await prisma.lead.update({ where: { id: lead.id }, data: { status: "ESTIMATE_SENT" } });
    if (status === "APPROVED") await prisma.lead.update({ where: { id: lead.id }, data: { status: "APPROVED", approvalMethod: "ESTIMATE", approvedAt: new Date() } });
    res.json({ status, version: latest.version });
  } catch (error) { next(error); }
});

app.post("/api/orders/:id/estimates", withUser, allowRoles(Role.OWNER, Role.FOREMAN), async (req, res, next) => {
  try {
    const input = estimateSchema.parse(req.body);
    const order = await prisma.order.findFirst({ where: { id: req.params.id, companyId: req.user.companyId } });
    if (!order) return res.status(404).json({ error: "Заказ не найден" });
    if (order.status === "CANCELLED") return res.status(409).json({ error: "Нельзя менять смету отменённого заказа" });
    const total = input.quantity * input.unitPrice;
    const estimate = await prisma.estimate.create({ data: { ...input, total, orderId: order.id, companyId: req.user.companyId } });
    const sum = await prisma.estimate.aggregate({ where: { orderId: order.id, companyId: req.user.companyId }, _sum: { total: true } });
    await prisma.order.update({ where: { id: order.id }, data: { totalCost: sum._sum.total || 0 } });
    res.status(201).json({ estimate, totalCost: sum._sum.total || 0 });
  } catch (error) { next(error); }
});

const paymentSchema = z.object({
  amount: z.number().positive().max(100000000),
  paidAt: z.string().datetime(),
  method: z.string().max(80).optional(),
  note: z.string().max(1000).optional()
});
app.post("/api/orders/:id/payments", withUser, allowRoles(Role.OWNER), async (req, res, next) => {
  try {
    const input = paymentSchema.parse(req.body);
    const order = await prisma.order.findFirst({ where: { id: req.params.id, companyId: req.user.companyId } });
    if (!order) return res.status(404).json({ error: "Заказ не найден" });
    const payment = await prisma.payment.create({ data: { ...input, paidAt: new Date(input.paidAt), orderId: order.id, companyId: req.user.companyId } });
    res.status(201).json({ payment });
  } catch (error) { next(error); }
});

const expenseSchema = z.object({
  category: z.string().trim().min(2).max(100),
  amount: z.number().positive().max(100000000),
  spentAt: z.string().datetime(),
  note: z.string().max(1000).optional()
});
app.post("/api/orders/:id/expenses", withUser, allowRoles(Role.OWNER), async (req, res, next) => {
  try {
    const input = expenseSchema.parse(req.body);
    const order = await prisma.order.findFirst({ where: { id: req.params.id, companyId: req.user.companyId } });
    if (!order) return res.status(404).json({ error: "Заказ не найден" });
    const expense = await prisma.expense.create({ data: { ...input, spentAt: new Date(input.spentAt), orderId: order.id, companyId: req.user.companyId } });
    res.status(201).json({ expense });
  } catch (error) { next(error); }
});


app.get("/api/dashboard", withUser, async (req, res, next) => {
  try {
    const now = new Date();
    const dayStart = new Date(now); dayStart.setHours(0,0,0,0);
    const dayEnd = new Date(dayStart); dayEnd.setDate(dayEnd.getDate()+1);
    const orderWhere = { companyId: req.user.companyId, ...(req.user.role === Role.MASTER ? { assigneeId: req.user.id } : {}) };
    const taskWhere = { companyId: req.user.companyId, ...(req.user.role === Role.MASTER ? { assigneeId: req.user.id } : {}) };
    const [tasks, events, orders] = await Promise.all([
      prisma.workTask.findMany({ where: taskWhere, orderBy: [{ dueAt: "asc" }, { createdAt: "asc" }], include: { order: { select: { id: true, clientName: true, service: true } }, assignee: { select: { id: true, name: true } } } }),
      prisma.calendarEvent.findMany({ where: { companyId: req.user.companyId, eventAt: { gte: dayStart, lt: dayEnd }, OR: [{ orderId: null }, { order: { status: { not: "CANCELLED" } } }], ...(req.user.role === Role.MASTER ? { order: { assigneeId: req.user.id, status: { not: "CANCELLED" } } } : {}) }, orderBy: { eventAt: "asc" }, include: { order: { select: { id: true, clientName: true } }, lead: { select: { id: true, service: true, client: { select: { name: true } } } } } }),
      prisma.order.findMany({ where: { ...orderWhere, status: { in: ["NEW", "IN_PROGRESS", "WAITING"] } }, select: { id: true, clientName: true, service: true, startDate: true, endDate: true, status: true } })
    ]);
    const activeTasks = tasks.filter(t => t.status !== "DONE");
    res.json({
      tasks: activeTasks,
      overdue: activeTasks.filter(t => t.dueAt && t.dueAt < now),
      today: activeTasks.filter(t => t.dueAt && t.dueAt >= dayStart && t.dueAt < dayEnd),
      events, orders
    });
  } catch (error) { next(error); }
});

app.get("/api/notifications", withUser, async (req, res, next) => {
  try {
    const notifications = await prisma.notification.findMany({ where: { userId: req.user.id, companyId: req.user.companyId }, orderBy: { createdAt: "desc" }, take: 30 });
    res.json({ notifications, unread: notifications.filter(n => !n.readAt).length });
  } catch (error) { next(error); }
});
app.patch("/api/notifications/:id/read", withUser, async (req, res, next) => {
  try {
    const result = await prisma.notification.updateMany({ where: { id: req.params.id, userId: req.user.id, companyId: req.user.companyId, readAt: null }, data: { readAt: new Date() } });
    res.json({ updated: result.count });
  } catch (error) { next(error); }
});
app.post("/api/notifications/read-all", withUser, async (req, res, next) => {
  try {
    const result = await prisma.notification.updateMany({ where: { userId: req.user.id, companyId: req.user.companyId, readAt: null }, data: { readAt: new Date() } });
    res.json({ updated: result.count });
  } catch (error) { next(error); }
});

app.get("/api/finance/summary", withUser, allowRoles(Role.OWNER), async (req, res, next) => {
  try {
    const [orders, payments, expenses] = await Promise.all([
      prisma.order.findMany({ where: { companyId: req.user.companyId }, select: { id: true, clientName: true, totalCost: true, status: true }, orderBy: { updatedAt: "desc" } }),
      prisma.payment.aggregate({ where: { companyId: req.user.companyId }, _sum: { amount: true } }),
      prisma.expense.aggregate({ where: { companyId: req.user.companyId }, _sum: { amount: true } })
    ]);
    const received = Number(payments._sum.amount || 0), spent = Number(expenses._sum.amount || 0);
    res.json({ orders, received, expenses: spent, profit: received - spent });
  } catch (error) { next(error); }
});

app.get("/api/calendar", withUser, async (req, res, next) => {
  try {
    const where = { companyId: req.user.companyId };
    if (req.user.role === Role.MASTER) where.order = { assigneeId: req.user.id };
    const [events, orders, leads] = await Promise.all([
      prisma.calendarEvent.findMany({ where, orderBy: { eventAt: "asc" }, include: { order: { select: { id: true, clientName: true } }, lead: { select: { id: true, service: true, client: { select: { name: true } } } } } }),
      prisma.order.findMany({ where: { companyId: req.user.companyId, status: { not: "CANCELLED" }, ...(req.user.role === Role.MASTER ? { assigneeId: req.user.id } : {}) }, select: { id: true, clientName: true, startDate: true, endDate: true, status: true } }),
      req.user.role === Role.MASTER ? [] : prisma.lead.findMany({ where: { companyId: req.user.companyId, status: { notIn: ["LOST", "CONVERTED"] } }, select: { id: true, service: true, status: true, address: true, client: { select: { name: true } } } })
    ]);
    res.json({ events, orders, leads });
  } catch (error) { next(error); }
});

const eventSchema = z.object({
  title: z.string().trim().min(2).max(180),
  type: z.string().max(60).optional(),
  eventAt: z.string().datetime(),
  orderId: z.string().nullable().optional(),
  leadId: z.string().nullable().optional(),
  note: z.string().max(2000).optional()
});
app.post("/api/calendar/events", withUser, allowRoles(Role.OWNER, Role.FOREMAN), async (req, res, next) => {
  try {
    const input = eventSchema.parse(req.body);
    if (input.orderId && input.leadId) return res.status(400).json({ error: "Событие можно привязать либо к обращению, либо к заказу" });
    if (input.orderId) {
      const order = await prisma.order.findFirst({ where: { id: input.orderId, companyId: req.user.companyId } });
      if (!order) return res.status(400).json({ error: "Заказ не найден в компании" });
      if (order.status === "CANCELLED") return res.status(409).json({ error: "Нельзя планировать событие для отменённого заказа" });
    }
    if (input.leadId) {
      const lead = await prisma.lead.findFirst({ where: { id: input.leadId, companyId: req.user.companyId } });
      if (!lead) return res.status(400).json({ error: "Обращение не найдено в компании" });
    }
    const event = await prisma.calendarEvent.create({ data: { ...input, eventAt: new Date(input.eventAt), companyId: req.user.companyId } });
    res.status(201).json({ event });
  } catch (error) { next(error); }
});

app.get("/api/team", withUser, allowRoles(Role.OWNER, Role.FOREMAN), async (req, res, next) => {
  try {
    const team = await prisma.user.findMany({
      where: { companyId: req.user.companyId, active: true },
      select: { id: true, name: true, email: true, role: true, active: true },
      orderBy: { createdAt: "asc" }
    });
    res.json({ team });
  } catch (error) { next(error); }
});

const inviteSchema = z.object({
  name: z.string().trim().min(2).max(120),
  email: z.string().trim().email().max(254).transform(v => v.toLowerCase()),
  role: z.enum(["FOREMAN", "MASTER"])
});

app.post("/api/team/invitations", withUser, allowRoles(Role.OWNER), async (req, res, next) => {
  try {
    if (isProduction) {
      return res.status(503).json({ error: "Отправка приглашений ещё не подключена. Не создавайте приглашение, пока не настроена доставка email." });
    }
    const input = inviteSchema.parse(req.body);
    const token = crypto.randomBytes(32).toString("base64url");
    const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
    const invitation = await prisma.invitation.create({
      data: {
        companyId: req.user.companyId,
        name: input.name,
        email: input.email,
        role: input.role,
        tokenHash,
        expiresAt: new Date(Date.now() + 1000 * 60 * 60 * 24 * 3)
      },
      select: { id: true, email: true, role: true, expiresAt: true }
    });
    // Development convenience only. Production must send this token by email
    // and must never expose it in the API response or logs.
    res.status(201).json({
      invitation,
      ...(isProduction ? {} : { developmentToken: token, note: "Только для локальной разработки; в production токен отправляется по email." })
    });
  } catch (error) { next(error); }
});

const acceptSchema = z.object({
  token: z.string().min(20).max(200),
  password: z.string().min(12).max(200)
});

app.post("/api/team/accept-invitation", authLimiter, async (req, res, next) => {
  try {
    const input = acceptSchema.parse(req.body);
    const tokenHash = crypto.createHash("sha256").update(input.token).digest("hex");
    const invitation = await prisma.invitation.findUnique({ where: { tokenHash } });
    if (!invitation || invitation.acceptedAt || invitation.expiresAt < new Date()) {
      return res.status(400).json({ error: "Приглашение недействительно или истекло" });
    }
    const passwordHash = await bcrypt.hash(input.password, 12);
    const user = await prisma.$transaction(async tx => {
      const created = await tx.user.create({
        data: {
          companyId: invitation.companyId,
          name: invitation.name,
          email: invitation.email,
          passwordHash,
          role: invitation.role
        },
        select: { id: true, name: true, email: true, role: true, companyId: true }
      });
      const consumed = await tx.invitation.updateMany({
        where: { id: invitation.id, acceptedAt: null, expiresAt: { gt: new Date() } },
        data: { acceptedAt: new Date() }
      });
      if (consumed.count !== 1) {
        throw Object.assign(new Error("Приглашение уже использовано или истекло"), { code: "INVITATION_ALREADY_USED", status: 409 });
      }
      return created;
    });
    res.status(201).json({ user });
  } catch (error) {
    if (error.code === "P2002") return res.status(409).json({ error: "Пользователь с таким email уже зарегистрирован" });
    next(error);
  }
});

app.use((error, _req, res, _next) => {
  if (error?.type === "entity.parse.failed") return res.status(400).json({ error: "Некорректный JSON в запросе" });
  if (error?.type === "entity.too.large") return res.status(413).json({ error: "Слишком большой запрос" });
  if (error instanceof z.ZodError) {
    return res.status(400).json({ error: "Проверьте введённые данные", details: error.issues });
  }
  if (Number.isInteger(error?.status) && error.status >= 400 && error.status < 500) {
    return res.status(error.status).json({ error: error.message || "Запрос не может быть выполнен" });
  }
  // Keep internal errors out of client responses.
  console.error(error);
  res.status(500).json({ error: "Внутренняя ошибка сервера" });
});

const httpServer = app.listen(port, () => {
  console.log(`MasterFlow API listening on http://localhost:${port}`);
});

let shutdownStarted = false;
async function gracefulShutdown(signal) {
  if (shutdownStarted) return;
  shutdownStarted = true;
  console.log(`Received ${signal}; closing HTTP server and database connections.`);
  const forceExit = setTimeout(() => process.exit(1), 15000);
  forceExit.unref();
  httpServer.close(async () => {
    try {
      await prisma.$disconnect();
      await pgPool.end();
      clearTimeout(forceExit);
      process.exitCode = 0;
    } catch (error) {
      console.error("Shutdown error:", error);
      clearTimeout(forceExit);
      process.exitCode = 1;
    }
  });
}
process.on("SIGINT", () => gracefulShutdown("SIGINT"));
process.on("SIGTERM", () => gracefulShutdown("SIGTERM"));
