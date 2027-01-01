import { Hono } from 'hono';
import { Bindings } from '../types';
import { createNotification, computePoints, normalizeDate } from '../helpers/utils';
import { notifyContentChanged } from '../helpers/indexnow';
import { renumberHkgdRanks } from '../helpers/cron';
import { authenticateToken } from '../helpers/auth';
import { fetchGdLevelFull, extractGdSongInfo } from '../helpers/gd';
import { applyRankWithShift } from './platformer';
import { invalidateLevelsCache } from './levels';

function todaySlash(): string {
  return normalizeDate(new Date().toISOString()) || new Date().toISOString().slice(0, 10).replace(/-/g, '/');
}

function parseJsonSafe(value: any): any {
  if (value === null || value === undefined) return null;
  if (typeof value !== 'string') return value;
  try { return JSON.parse(value); } catch { return null; }
}

async function notifySubmitter(db: D1Database, sub: any, type: string, title: string, message: string) {
  const submitter = sub.submitted_by;
  if (!submitter) return;
  const user = await db.prepare('SELECT id FROM users WHERE player_name = ? OR username = ? OR LOWER(player_name) = LOWER(?) LIMIT 1')
    .bind(submitter, submitter, submitter).first() as any;
  if (user) {
    await createNotification(db, user.id, type, title, message);
  }
}

export function registerSubmissionRoutes(app: Hono<{ Bindings: Bindings }>) {
  app.get('/api/pending-submissions', authenticateToken, async (c) => {
    try {
      const submissions = await c.env.DB.prepare(
        "SELECT * FROM pending_submissions WHERE status = 'pending' ORDER BY submitted_at DESC"
      ).all();

      return c.json((submissions.results || []).map((s: any) => ({
        id: s.id,
        levelId: s.level_id,
        levelName: s.level_name,
        isNewLevel: s.is_new_level === 1,
        record: parseJsonSafe(s.record_data) || {},
        levelData: s.level_data ? parseJsonSafe(s.level_data) : null,
        submittedAt: s.submitted_at,
        submittedBy: s.submitted_by,
        status: s.status,
        isPlatformer: s.is_platformer === 1,
        adminDecidesDifficulty: s.admin_decides_difficulty === 1,
        aredlRank: s.aredl_rank ?? null,
        adminNotes: s.admin_notes ?? null,
      })));
    } catch (error) {
      console.error('Error fetching submissions:', error);
      return c.json({ error: 'Failed to fetch submissions' }, 500);
    }
  });

  // Public record submission. Clients cannot set the status or choose the ID.
  app.post('/api/pending-submissions', async (c) => {
    try {
      const data = await c.req.json();
      const levelId = String(data.levelId ?? '').trim();
      const levelName = String(data.levelName ?? '').trim();
      const recordObj = data.record && typeof data.record === 'object' ? data.record : parseJsonSafe(data.record_data);
      if (!levelId || !levelName || !recordObj || !recordObj.player) {
        return c.json({ error: 'levelId, levelName and record.player are required' }, 400);
      }
      const actualRecordData = JSON.stringify(recordObj);
      const levelData = data.level_data ? (typeof data.level_data === 'string' ? data.level_data : JSON.stringify(data.level_data)) : null;
      const submittedBy = String(data.submittedBy || recordObj.player || '').trim();
      const submittedAt = new Date().toISOString();
      const id = `sub-${crypto.randomUUID()}`;

      await c.env.DB.prepare(`
        INSERT INTO pending_submissions (id, level_id, level_name, is_new_level, record_data, level_data, submitted_at, submitted_by, status, aredl_rank)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
      `).bind(id, levelId, levelName, data.isNewLevel ? 1 : 0, actualRecordData, levelData, submittedAt, submittedBy, data.aredlRank ?? null).run();

      return c.json({ success: true, id, message: 'Submission created successfully' }, 201);
    } catch (error) {
      console.error('Error creating submission:', error);
      return c.json({ error: 'Failed to create submission' }, 500);
    }
  });

  // Public platformer submission. Status is always pending and the admin decides difficulty.
  app.post('/api/platformer-submissions', async (c) => {
    try {
      const data = await c.req.json();
      const levelId = String(data.levelId ?? '').trim();
      const levelName = String(data.levelName ?? '').trim();
      const recordObj = data.record && typeof data.record === 'object' ? data.record : parseJsonSafe(data.record_data);
      if (!levelId || !levelName || !recordObj || !recordObj.player) {
        return c.json({ error: 'levelId, levelName and record.player are required' }, 400);
      }
      const recordDataStr = JSON.stringify(recordObj);
      const submittedBy = String(data.submittedBy || recordObj.player || '').trim();
      const submittedAt = new Date().toISOString();
      const id = `platsub-${crypto.randomUUID()}`;

      await c.env.DB.prepare(`
        INSERT INTO pending_submissions (id, level_id, level_name, is_new_level, record_data, level_data, submitted_at, submitted_by, status, is_platformer, admin_decides_difficulty)
        VALUES (?, ?, ?, ?, ?, NULL, ?, ?, 'pending', 1, 1)
      `).bind(id, levelId, levelName, data.isNewLevel ? 1 : 0, recordDataStr, submittedAt, submittedBy).run();

      return c.json({
        success: true, id,
        message: 'Platformer submission created successfully. Admin will review and decide difficulty placement.',
        requiresAdminReview: true, adminDecidesDifficulty: true,
      }, 201);
    } catch (error) {
      console.error('Error creating platformer submission:', error);
      return c.json({ error: 'Failed to create platformer submission', details: error instanceof Error ? error.message : 'Unknown error' }, 500);
    }
  });

  app.put('/api/pending-submissions/:id', authenticateToken, async (c) => {
    try {
      const id = c.req.param('id');
      const body = await c.req.json();
      const { status, adminNotes, hkgdPlatRank } = body;
      if (!['pending', 'approved', 'rejected'].includes(status)) return c.json({ error: 'Invalid status' }, 400);

      const sub = await c.env.DB.prepare('SELECT * FROM pending_submissions WHERE id = ?').bind(id).first() as any;
      if (!sub) return c.json({ error: 'Submission not found' }, 404);
      if (sub.status !== 'pending') {
        return c.json({ error: `Submission has already been ${sub.status}` }, 409);
      }

      let platRank: number | null = null;
      if (sub.is_platformer === 1 && hkgdPlatRank !== null && hkgdPlatRank !== undefined && hkgdPlatRank !== '') {
        platRank = parseInt(hkgdPlatRank, 10);
        if (!Number.isFinite(platRank) || platRank < 1) {
          return c.json({ error: 'hkgdPlatRank must be a positive integer or null' }, 400);
        }
      }

      // Atomically claim the submission so concurrent approvals cannot double-insert records.
      const claimed = await c.env.DB.prepare(
        "UPDATE pending_submissions SET status = ?, admin_notes = ? WHERE id = ? AND status = 'pending'"
      ).bind(status, adminNotes || null, id).run();
      if (!claimed.meta.changes) {
        return c.json({ error: 'Submission was already processed' }, 409);
      }

      try {
        if (status === 'approved') {
          if (sub.is_platformer === 1) {
            await approvePlatformerSubmission(c.env.DB, sub, platRank);
          } else {
            await approveClassicSubmission(c.env.DB, sub);
          }
          notifyContentChanged(c.env);
          await invalidateLevelsCache();
        } else if (status === 'rejected') {
          await notifySubmitter(c.env.DB, sub, 'submission_rejected',
            'Record Rejected',
            `Your record on ${sub.level_name} has been rejected.`
          );
        }
      } catch (approvalError) {
        // Roll the claim back so the admin can retry after fixing transient issues.
        await c.env.DB.prepare(
          "UPDATE pending_submissions SET status = 'pending', admin_notes = ? WHERE id = ?"
        ).bind(sub.admin_notes ?? null, id).run().catch(() => {});
        throw approvalError;
      }

      return c.json({ success: true, message: 'Submission updated successfully' });
    } catch (error) {
      console.error('Error updating submission:', error);
      return c.json({ error: 'Failed to update submission', details: error instanceof Error ? error.message : 'Unknown error' }, 500);
    }
  });
}

async function approveClassicSubmission(db: D1Database, sub: any) {
  const recordData = parseJsonSafe(sub.record_data) || {};
  const levelData = parseJsonSafe(sub.level_data) || {};
  const gameLevelId = String(sub.level_id || levelData.levelId || '').trim();
  if (!gameLevelId) throw new Error('Submission is missing a level ID');

  const player = String(recordData.player || sub.submitted_by || '').trim();
  if (!player) throw new Error('Submission is missing a player name');

  let gdFull: any = null;
  try { gdFull = await fetchGdLevelFull(gameLevelId); } catch {}
  const { songId, songName } = extractGdSongInfo(gdFull);

  let level = await db.prepare('SELECT * FROM levels WHERE level_id = ?').bind(gameLevelId).first() as any;
  if (!level) {
    level = await db.prepare('SELECT * FROM levels WHERE id = ?').bind(gameLevelId).first() as any;
  }
  if (!level) {
    let aredlMatch: any = null;
    try {
      const aredlRes = await fetch('https://api.aredl.net/v2/api/aredl/levels?page=1&limit=2000');
      if (aredlRes.ok) {
        const aredlData = await aredlRes.json() as any[];
        if (Array.isArray(aredlData)) {
          aredlMatch = aredlData.find((l: any) => String(l.level_id) === gameLevelId) || null;
        }
      }
    } catch {}

    const aredlRank = Number(sub.aredl_rank ?? aredlMatch?.position ?? levelData.aredlRank ?? 0) || null;
    const name = gdFull?.cache_level_name || levelData.name || sub.level_name || `Level ${gameLevelId}`;
    const creator = gdFull?.cache_username || levelData.creator || 'Unknown';
    const verifier = levelData.verifier || creator || 'Unknown';
    const description = levelData.description || aredlMatch?.description || null;
    const tags = Array.isArray(levelData.tags) && levelData.tags.length ? levelData.tags : ['Overall'];
    const thumbnail = `https://levelthumbs.prevter.me/thumbnail/${gameLevelId}`;

    let newId = `hkgd-${gameLevelId}`;
    const collision = await db.prepare('SELECT id FROM levels WHERE id = ?').bind(newId).first();
    if (collision) newId = gameLevelId;

    let hkgdRank = aredlRank;
    if (hkgdRank == null) {
      const maxRow = await db.prepare('SELECT MAX(hkgd_rank) as maxRank FROM levels').first() as any;
      hkgdRank = (maxRow?.maxRank || 0) + 1;
    }

    await db.prepare(`
      INSERT INTO levels (id, hkgd_rank, aredl_rank, pemonlist_rank, name, creator, verifier, level_id,
        description, thumbnail, song_id, song_name, tags, date_added)
      VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(newId, hkgdRank, aredlRank, name, creator, verifier, gameLevelId,
      description, thumbnail, songId, songName, JSON.stringify(tags), todaySlash()).run();
    level = await db.prepare('SELECT * FROM levels WHERE id = ?').bind(newId).first() as any;
  } else if (!level.song_name && songName) {
    await db.prepare('UPDATE levels SET song_name = ?, song_id = COALESCE(song_id, ?) WHERE id = ?')
      .bind(songName, songId, level.id).run();
  }

  // Keep HKGD ranks sequential after inserting/updating level metadata.
  await renumberHkgdRanks(db);
  const refreshed = await db.prepare('SELECT id, hkgd_rank FROM levels WHERE id = ?').bind(level.id).first() as any;
  const rank = refreshed?.hkgd_rank != null ? Number(refreshed.hkgd_rank) : null;

  const recordDate = normalizeDate(recordData.date) || normalizeDate(sub.submitted_at) || todaySlash();
  const videoUrl = recordData.videoUrl || recordData.video_url || null;
  const fps = recordData.fps !== null && recordData.fps !== undefined && recordData.fps !== '' ? String(recordData.fps) : null;
  const cbf = recordData.cbf ? 1 : 0;
  const parsedAttempts = recordData.attempts !== null && recordData.attempts !== undefined && recordData.attempts !== ''
    ? parseInt(recordData.attempts, 10) : NaN;
  const attempts = Number.isFinite(parsedAttempts) ? parsedAttempts : null;

  let recordPoints: number | null = null;
  if (rank) {
    const totalRow = await db.prepare(
      'SELECT COUNT(*) as cnt FROM levels WHERE hkgd_rank IS NOT NULL AND hkgd_rank > 0 AND (hidden IS NULL OR hidden != 1)'
    ).first() as any;
    recordPoints = computePoints(rank, totalRow?.cnt || 0);
  }

  // Guard against duplicate record insertion (e.g. from retried/replayed requests).
  const existingRecord = await db.prepare(
    'SELECT id FROM records WHERE level_id = ? AND LOWER(player) = LOWER(?) AND date = ? LIMIT 1'
  ).bind(level.id, player, recordDate).first();
  if (!existingRecord) {
    await db.prepare(`
      INSERT INTO records (level_id, player, date, video_url, fps, cbf, attempts, points)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(level.id, player, recordDate, videoUrl, fps, cbf, attempts, recordPoints).run();
  }

  await notifySubmitter(db, sub, 'submission_approved',
    'Record Accepted',
    `Your record on ${sub.level_name} has been accepted!`
  );
}

async function approvePlatformerSubmission(db: D1Database, sub: any, rank: number | null) {
  const recordData = parseJsonSafe(sub.record_data) || {};
  const gameLevelId = String(sub.level_id || '').trim();
  if (!gameLevelId) throw new Error('Submission is missing a level ID');

  const player = String(recordData.player || sub.submitted_by || '').trim();
  if (!player) throw new Error('Submission is missing a player name');

  let gdFull: any = null;
  try { gdFull = await fetchGdLevelFull(gameLevelId); } catch {}
  const { songId, songName } = extractGdSongInfo(gdFull);

  let level = await db.prepare('SELECT * FROM platformer_levels WHERE level_id = ?').bind(gameLevelId).first() as any;
  if (!level) {
    level = await db.prepare('SELECT * FROM platformer_levels WHERE id = ?').bind(gameLevelId).first() as any;
  }
  if (!level) {
    const name = gdFull?.cache_level_name || sub.level_name || `Level ${gameLevelId}`;
    const creator = gdFull?.cache_username || 'Unknown';
    const thumbnail = `https://levelthumbs.prevter.me/thumbnail/${gameLevelId}`;

    let platId = `plat-${gameLevelId}`;
    const collision = await db.prepare('SELECT id FROM platformer_levels WHERE id = ?').bind(platId).first();
    if (collision) platId = `plat-${gameLevelId}-${Date.now()}`;

    await db.prepare(`
      INSERT INTO platformer_levels (id, hkgd_plat_rank, hkgd_rank, name, creator, verifier, level_id,
        description, thumbnail, song_id, song_name, tags, date_added)
      VALUES (?, NULL, NULL, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?)
    `).bind(platId, name, creator, creator, gameLevelId, thumbnail, songId, songName,
      JSON.stringify(['Platformer']), todaySlash()).run();
    level = await db.prepare('SELECT * FROM platformer_levels WHERE id = ?').bind(platId).first() as any;
  } else if (!level.song_name && songName) {
    await db.prepare('UPDATE platformer_levels SET song_name = ?, song_id = COALESCE(song_id, ?) WHERE id = ?')
      .bind(songName, songId, level.id).run();
  }

  if (rank != null) {
    await applyRankWithShift(db, level.id, rank);
  }
  const refreshed = await db.prepare('SELECT id, hkgd_plat_rank FROM platformer_levels WHERE id = ?').bind(level.id).first() as any;
  const currentRank = refreshed?.hkgd_plat_rank != null ? Number(refreshed.hkgd_plat_rank) : null;

  const recordDate = normalizeDate(recordData.date) || normalizeDate(sub.submitted_at) || todaySlash();
  const videoUrl = recordData.videoUrl || recordData.video_url || null;
  const fps = recordData.fps !== null && recordData.fps !== undefined && recordData.fps !== '' ? String(recordData.fps) : null;
  const cbf = recordData.cbf ? 1 : 0;
  const parsedAttempts = recordData.attempts !== null && recordData.attempts !== undefined && recordData.attempts !== ''
    ? parseInt(recordData.attempts, 10) : NaN;
  const attempts = Number.isFinite(parsedAttempts) ? parsedAttempts : null;

  let recordPoints: number | null = null;
  if (currentRank) {
    const totalRow = await db.prepare(
      'SELECT COUNT(*) as cnt FROM platformer_levels WHERE hkgd_plat_rank IS NOT NULL AND hkgd_plat_rank > 0'
    ).first() as any;
    recordPoints = computePoints(currentRank, totalRow?.cnt || 0);
  }

  const existingRecord = await db.prepare(
    'SELECT id FROM platformer_records WHERE level_id = ? AND LOWER(player) = LOWER(?) AND date = ? LIMIT 1'
  ).bind(level.id, player, recordDate).first();
  if (!existingRecord) {
    await db.prepare(`
      INSERT INTO platformer_records (level_id, player, date, video_url, fps, cbf, attempts, points)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(level.id, player, recordDate, videoUrl, fps, cbf, attempts, recordPoints).run();
  }

  await notifySubmitter(db, sub, 'submission_approved',
    'Platformer Record Accepted',
    currentRank != null
      ? `Your platformer record on ${sub.level_name} has been accepted!`
      : `Your platformer record on ${sub.level_name} has been accepted! An admin will place it on the list.`
  );
}
