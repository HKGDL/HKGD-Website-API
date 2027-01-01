import { SignJWT, jwtVerify } from 'jose';
import { Bindings } from '../types';

const USER_JWT_EXPIRY = '7d';
const USER_JWT_EXPIRY_REMEMBER = '365d';

export async function createUserJwt(user: any, jwtSecret: string, rememberMe?: boolean): Promise<string> {
  return await new SignJWT({
    userId: user.id,
    username: user.username,
    isAdmin: user.is_admin === 1 || user.is_admin === true,
    timestamp: Date.now(),
  })
    .setProtectedHeader({ alg: 'HS256' })
    .setExpirationTime(rememberMe ? USER_JWT_EXPIRY_REMEMBER : USER_JWT_EXPIRY)
    .sign(new TextEncoder().encode(jwtSecret));
}

function getToken(c: any): string | null {
  return c.req.header('Authorization')?.replace('Bearer ', '') ||
         c.req.header('Cookie')?.match(/hkgd_admin_token=([^;]+)/)?.[1] ||
         null;
}

async function verifyJwt(c: any, token: string): Promise<any | null> {
  const secret = c.env.JWT_SECRET;
  if (!secret) throw new Error('JWT_SECRET not configured');
  const { payload } = await jwtVerify(token, new TextEncoder().encode(secret));
  return payload;
}

async function isStillAdmin(c: any, payload: any): Promise<boolean> {
  if (!payload?.userId) return true;
  try {
    const row = await c.env.DB.prepare('SELECT is_admin FROM users WHERE id = ?')
      .bind(payload.userId).first() as any;
    return !!row && (row.is_admin === 1 || row.is_admin === true);
  } catch (error) {
    console.error('Admin status check failed:', error);
    return false;
  }
}

// Full admin access. Rejects MOTD-only tokens and rechecks the database so a
// demoted or deleted admin loses access immediately.
export async function authenticateToken(c: any, next: any) {
  const token = getToken(c);
  if (!token) return c.json({ error: 'Access token required' }, 401);

  let payload: any;
  try {
    payload = await verifyJwt(c, token);
  } catch (error: any) {
    if (error?.message === 'JWT_SECRET not configured') {
      return c.json({ error: 'Server configuration error' }, 500);
    }
    return c.json({ error: 'Invalid or expired token' }, 403);
  }

  if (payload?.isAdmin !== true) return c.json({ error: 'Not authorized' }, 403);
  if (!(await isStillAdmin(c, payload))) return c.json({ error: 'Not authorized' }, 403);

  c.set('user', payload);
  await next();
}

// Admin panel access that also accepts the limited MOTD token issued by
// POST /api/auth/login with MOTD_ADMIN_PASSWORD.
export async function authenticateAdminOrMotd(c: any, next: any) {
  const token = getToken(c);
  if (!token) return c.json({ error: 'Access token required' }, 401);

  let payload: any;
  try {
    payload = await verifyJwt(c, token);
  } catch (error: any) {
    if (error?.message === 'JWT_SECRET not configured') {
      return c.json({ error: 'Server configuration error' }, 500);
    }
    return c.json({ error: 'Invalid or expired token' }, 403);
  }

  const isFullAdmin = payload?.isAdmin === true;
  const isMotd = payload?.isAdmin === 'motd';
  if (!isFullAdmin && !isMotd) return c.json({ error: 'Not authorized' }, 403);
  if (isFullAdmin && !(await isStillAdmin(c, payload))) {
    return c.json({ error: 'Not authorized' }, 403);
  }

  c.set('user', payload);
  await next();
}

export async function authenticateUser(c: any, next: any) {
  const auth = c.req.header('Authorization');
  if (!auth || !auth.startsWith('Bearer ')) return c.json({ error: 'Access token required' }, 401);

  let payload: any;
  try {
    payload = await verifyJwt(c, auth.slice(7));
  } catch (error: any) {
    if (error?.message === 'JWT_SECRET not configured') {
      return c.json({ error: 'Server configuration error' }, 500);
    }
    return c.json({ error: 'Invalid or expired token' }, 403);
  }

  if (!payload?.userId) return c.json({ error: 'Invalid token' }, 403);
  c.set('user', payload);
  await next();
}
