export function getClientIP(c: any): string {
  // Prefer Cloudflare's trusted connecting IP header; fall back to proxy headers
  // only when running outside Cloudflare (local dev).
  let ip = c.req.header('cf-connecting-ip')?.trim() ||
           c.req.header('x-real-ip')?.trim() ||
           c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ||
           '127.0.0.1';
  if (ip === '::1' || ip === '::ffff:127.0.0.1') ip = '127.0.0.1';
  if (ip.startsWith('::ffff:')) ip = ip.substring(7);
  return ip || '127.0.0.1';
}

// Normalize date strings (YYYY-MM-DD, YY/MM/DD, ISO timestamps) to the
// YYYY/MM/DD format used throughout the database.
export function normalizeDate(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  const s = String(value).trim();
  if (!s) return null;
  let m = s.match(/^(\d{2})[\/\-](\d{2})[\/\-](\d{2})$/);
  if (m) return `20${m[1]}/${m[2]}/${m[3]}`;
  m = s.match(/^(\d{4})[\/\-](\d{2})[\/\-](\d{2})(?:[T\s].*)?$/);
  if (m) return `${m[1]}/${m[2]}/${m[3]}`;
  return null;
}

export function computePoints(rank: number, totalLevels: number): number {
  if (!totalLevels || totalLevels <= 0) return 1;
  if (rank <= 0) rank = 1;
  if (rank > totalLevels) rank = totalLevels;
  return Math.max(1, Math.round(500 * (1 - Math.log10(rank) / Math.log10(totalLevels))));
}

export async function createNotification(db: D1Database, userId: string, type: string, title: string, message: string): Promise<void> {
  const id = `notif-${crypto.randomUUID()}`;
  const now = new Date().toISOString();
  await db.prepare(`
    INSERT INTO notifications (id, user_id, type, title, message, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `).bind(id, userId, type, title, message, now).run();
}
