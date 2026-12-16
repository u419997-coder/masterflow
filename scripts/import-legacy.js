#!/usr/bin/env node
/**
 * Import a MasterFlow 1.x JSON backup into an existing SaaS company.
 *
 * Usage:
 *   node scripts/import-legacy.js --file ./masterflow-backup.json --owner owner@example.com --dry-run
 *   node scripts/import-legacy.js --file ./masterflow-backup.json --owner owner@example.com
 *
 * The importer never creates a company or owner account. It maps legacy team
 * members to inactive placeholder accounts (random passwords) so assignments
 * can be retained; invite them again from the SaaS UI to activate real access.
 */
const fs = require('node:fs');
const crypto = require('node:crypto');
const bcrypt = require('bcryptjs');
const { PrismaClient } = require('@prisma/client');

const prisma = new PrismaClient();
const args = process.argv.slice(2);
function arg(name) { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : null; }
const file = arg('--file');
const ownerEmail = (arg('--owner') || '').trim().toLowerCase();
const dryRun = args.includes('--dry-run');
if (!file || !ownerEmail) {
  console.error('Usage: node scripts/import-legacy.js --file backup.json --owner owner@example.com [--dry-run]');
  process.exit(2);
}
const num = (v, fallback = 0) => {
  const n = Number(String(v ?? '').replace(',', '.'));
  return Number.isFinite(n) ? n : fallback;
};
const dateOr = (v, fallback = new Date()) => {
  if (!v) return fallback;
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? fallback : d;
};
const dateOptional = (v) => {
  if (!v) return null;
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? null : d;
};
const clean = (v) => typeof v === 'string' && v.trim() ? v.trim() : null;
const statusMap = {
  'Новая': 'NEW', 'В работе': 'IN_PROGRESS',
  'Ожидает ответа': 'WAITING', 'Завершена': 'COMPLETED',
  'NEW': 'NEW', 'IN_PROGRESS': 'IN_PROGRESS', 'WAITING': 'WAITING', 'COMPLETED': 'COMPLETED'
};
const roleMap = (role) => {
  const s = String(role || '').toLowerCase();
  if (s.includes('прораб') || s.includes('foreman')) return 'FOREMAN';
  return 'MASTER';
};
async function main() {
  const backup = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (!backup || !backup.owner || !Array.isArray(backup.clients) || !Array.isArray(backup.estimates)) {
    throw new Error('Файл не похож на резервную копию МастерFlow 1.x (нужны owner, clients и estimates).');
  }
  const owner = await prisma.user.findUnique({ where: { email: ownerEmail }, include: { company: true } });
  if (!owner || owner.role !== 'OWNER') throw new Error('Не найден аккаунт владельца с указанным email.');
  const companyId = owner.companyId;

  const team = Array.isArray(backup.team) ? backup.team : [];
  const clients = backup.clients;
  const estimates = backup.estimates;
  const events = Array.isArray(backup.events) ? backup.events : [];
  const teamByLegacyId = new Map();
  const orderByLegacyId = new Map();
  const report = { orders: clients.length, estimates: estimates.length, payments: 0, expenses: 0, events: events.length, teamMembers: team.length };

  // Count nested records and calculate safe totals before writing anything.
  for (const c of clients) {
    const payments = Array.isArray(c.payments) ? c.payments : (num(c.revenue) > 0 ? [{ amount: c.revenue, date: c.revenueDate }] : []);
    report.payments += payments.length;
    report.expenses += Array.isArray(c.expenses) ? c.expenses.length : 0;
  }
  console.log(`${dryRun ? '[DRY RUN] ' : ''}Импорт в компанию «${owner.company.name}» (${owner.email})`);
  console.log(report);
  if (dryRun) {
    console.log('Проверка завершена. Для фактического импорта запустите команду без --dry-run.');
    return;
  }

  await prisma.$transaction(async (tx) => {
    // Import team identities first; no legacy password or access is carried over.
    for (const member of team) {
      const legacyId = String(member.id ?? '');
      const email = clean(member.email) || `legacy-${crypto.createHash('sha256').update(`${companyId}:${legacyId || member.name || crypto.randomUUID()}`).digest('hex').slice(0, 18)}@import.invalid`;
      let user = await tx.user.findFirst({ where: { companyId, email } });
      if (!user) {
        user = await tx.user.create({ data: {
          companyId, name: clean(member.name) || 'Сотрудник',
          email, role: roleMap(member.role), active: false,
          passwordHash: await bcrypt.hash(crypto.randomBytes(32).toString('hex'), 12)
        }});
      }
      teamByLegacyId.set(legacyId, user.id);
    }

    for (const c of clients) {
      const legacyId = String(c.id ?? '');
      let order = legacyId ? await tx.order.findFirst({ where: { companyId, legacyId } }) : null;
      if (!order) {
        const assigneeId = c.assigneeId != null ? (teamByLegacyId.get(String(c.assigneeId)) || null) : null;
        const startDate = dateOptional(c.startDate);
        const endDate = dateOptional(c.endDate);
        order = await tx.order.create({ data: {
          companyId, legacyId: legacyId || null,
          clientName: clean(c.name) || 'Без имени',
          phone: clean(c.phone), service: clean(c.service) || 'Услуга не указана',
          area: clean(c.area),
          address: clean(c.address), comment: clean(c.comment),
          status: statusMap[c.status] || 'NEW',
          startDate, endDate,
          totalCost: num(c.totalCost), assigneeId,
          createdAt: dateOr(c.created)
        }});
      }
      orderByLegacyId.set(legacyId, order.id);

      const linkedEstimates = estimates.filter(e => String(e.clientId ?? '') === legacyId);
      for (const e of linkedEstimates) {
        const eLegacy = String(e.id ?? '');
        const exists = eLegacy ? await tx.estimate.findFirst({ where: { companyId, legacyId: eLegacy } }) : null;
        if (!exists) {
          const qty = num(e.qty ?? e.quantity, 1), price = num(e.price ?? e.unitPrice);
          await tx.estimate.create({ data: {
            companyId, orderId: order.id, legacyId: eLegacy || null,
            work: clean(e.work) || 'Работа',
            quantity: qty, unitPrice: price, total: num(e.total, qty * price),
            createdAt: dateOr(e.created)
          }});
        }
      }

      const payments = Array.isArray(c.payments) ? c.payments : (num(c.revenue) > 0 ? [{ id: `legacy-revenue-${legacyId}`, amount: c.revenue, date: c.revenueDate, note: 'Перенесено из прежней версии' }] : []);
      for (const p of payments) {
        const pLegacy = String(p.id ?? '');
        const exists = pLegacy ? await tx.payment.findFirst({ where: { companyId, legacyId: pLegacy } }) : null;
        if (!exists && num(p.amount) > 0) await tx.payment.create({ data: {
          companyId, orderId: order.id, legacyId: pLegacy || null,
          amount: num(p.amount), paidAt: dateOr(p.date),
          method: clean(p.method), note: clean(p.note)
        }});
      }
      for (const x of (Array.isArray(c.expenses) ? c.expenses : [])) {
        const xLegacy = String(x.id ?? '');
        const exists = xLegacy ? await tx.expense.findFirst({ where: { companyId, legacyId: xLegacy } }) : null;
        if (!exists && num(x.amount) > 0) await tx.expense.create({ data: {
          companyId, orderId: order.id, legacyId: xLegacy || null,
          category: clean(x.category) || 'Прочее',
          amount: num(x.amount), spentAt: dateOr(x.date),
          note: clean(x.note)
        }});
      }
    }

    for (const ev of events) {
      const evLegacy = String(ev.id ?? '');
      const exists = evLegacy ? await tx.calendarEvent.findFirst({ where: { companyId, legacyId: evLegacy } }) : null;
      if (exists) continue;
      const orderId = ev.clientId != null ? (orderByLegacyId.get(String(ev.clientId)) || null) : null;
      const eventAt = dateOr(ev.date ? `${ev.date}T${ev.time || '09:00'}:00` : ev.at);
      await tx.calendarEvent.create({ data: {
        companyId, legacyId: evLegacy || null, orderId,
        title: clean(ev.title) || 'Событие',
        type: clean(ev.type) || 'MEETING', eventAt,
        note: clean(ev.note)
      }});
    }
  }, { timeout: 120000 });

  console.log('Импорт завершён. Команда перенесена как неактивные учётные записи: отправьте сотрудникам новые приглашения из МастерFlow.');
}
main().catch((err) => { console.error('Ошибка импорта:', err.message); process.exitCode = 1; })
  .finally(async () => { await prisma.$disconnect(); });
