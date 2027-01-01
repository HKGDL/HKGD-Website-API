import { Hono } from 'hono';
import { Bindings, safe } from '../types';
import { authenticateToken } from '../helpers/auth';
import { computePoints } from '../helpers/utils';
import { notifyContentChanged } from '../helpers/indexnow';
import { extractGdSongInfo, fetchGdLevelFull } from '../helpers/gd';

export function registerPlatformerRoutes(app: Hono<{ Bindings: Bindings }>) {
  app.get('/api/platformer-levels', async (c) => {
    try {
      const levels = await c.env.DB.prepare(`
        SELECT id, hkgd_plat_rank as hkgdPlatRank, hkgd_rank as hkgdRank, name, creator, verifier, level_id as levelId,
          description, thumbnail, song_id as songId, song_name as songName, tags,
          date_added as dateAdded, pack, difficulty
        FROM platformer_levels ORDER BY hkgd_plat_rank ASC, hkgd_rank ASC
      `).all();

      const allRecords = await c.env.DB.prepare(`
        SELECT id, level_id, player, date, video_url as videoUrl, fps, cbf, attempts, points
        FROM platformer_records ORDER BY date DESC
      `).all();

      const recordsByLevel: Record<string, any[]> = {};
      for (const r of (allRecords.results || [])) {
        if (!recordsByLevel[r.level_id as string]) recordsByLevel[r.level_id as string] = [];
        recordsByLevel[r.level_id as string].push({ ...r, cbf: r.cbf === 1 });
      }

      return c.json((levels.results || []).map((level: any) => ({
        ...level,
        tags: level.tags ? JSON.parse(level.tags) : [],
        records: recordsByLevel[level.id] || [],
      })));
    } catch (error) {
      console.error('Error fetching platformer levels:', error);
      return c.json({ error: 'Failed to fetch platformer levels' }, 500);
    }
  });

  app.get('/api/platformer-levels/:id', async (c) => {
    try {
      const level = await c.env.DB.prepare(`
        SELECT id, hkgd_plat_rank as hkgdPlatRank, hkgd_rank as hkgdRank, name, creator, verifier, level_id as levelId,
          description, thumbnail, song_id as songId, song_name as songName, tags,
          date_added as dateAdded, pack, difficulty
        FROM platformer_levels WHERE id = ?
      `).bind(c.req.param('id')).first();

      if (!level) return c.json({ error: 'Platformer level not found' }, 404);

      const records = await c.env.DB.prepare(`
        SELECT id, player, date, video_url as videoUrl, fps, cbf, attempts, points
        FROM platformer_records WHERE level_id = ? ORDER BY date DESC
      `).bind(c.req.param('id')).all();

      return c.json({
        ...level,
        tags: (level.tags as string) ? JSON.parse(level.tags as string) : [],
        records: (records.results || []).map((r: any) => ({ ...r, cbf: r.cbf === 1 })),
      });
    } catch (error) {
      console.error('Error fetching platformer level:', error);
      return c.json({ error: 'Failed to fetch platformer level' }, 500);
    }
  });

  app.get('/api/platformer-demons', async (c) => {
    try {
      const levels = await c.env.DB.prepare(`
        SELECT id, hkgd_plat_rank as hkgdPlatRank, hkgd_rank as hkgdRank, name, creator, verifier, level_id as levelId, description, thumbnail,
          song_id as songId, song_name as songName, tags, date_added as dateAdded, pack, difficulty
        FROM platformer_levels ORDER BY hkgd_plat_rank ASC, hkgd_rank ASC
      `).all();
      return c.json({ demons: levels.results || [] });
    } catch (error) {
      console.error('Error fetching platformer demons:', error);
      return c.json({ error: 'Failed to fetch platformer demons' }, 500);
    }
  });

  app.post('/api/platformer-levels', authenticateToken, async (c) => {
    try {
      const data = await c.req.json();
      const { id, hkgdPlatRank, hkgdRank, name, creator, verifier, levelId, description, thumbnail, songId, songName, tags, dateAdded, pack, difficulty } = data;
      await c.env.DB.prepare(`
        INSERT INTO platformer_levels (id, hkgd_plat_rank, hkgd_rank, name, creator, verifier, level_id, description, thumbnail, song_id, song_name, tags, date_added, pack, difficulty)
        VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).bind(safe(id), safe(hkgdRank), safe(name), safe(creator), safe(verifier), safe(levelId),
        safe(description), safe(thumbnail), safe(songId), safe(songName),
        JSON.stringify(tags || []), safe(dateAdded), safe(pack), safe(difficulty)).run();
      const desiredRank = hkgdPlatRank != null && hkgdPlatRank !== '' ? parseInt(hkgdPlatRank) : null;
      if (desiredRank != null && Number.isFinite(desiredRank) && desiredRank >= 1) {
        await applyRankWithShift(c.env.DB, safe(id), desiredRank);
      }
      notifyContentChanged(c.env);
      return c.json({ id, message: 'Platformer level created successfully' }, 201);
    } catch (error) {
      console.error('Error creating platformer level:', error);
      return c.json({ error: 'Failed to create platformer level', details: error instanceof Error ? error.message : 'Unknown error' }, 500);
    }
  });

  app.put('/api/platformer-levels/:id', authenticateToken, async (c) => {
    try {
      const data = await c.req.json();
      const { hkgdPlatRank, hkgdRank, name, creator, verifier, levelId, description, thumbnail, songId, songName, tags, dateAdded, pack, difficulty } = data;
      await c.env.DB.prepare(`
        UPDATE platformer_levels SET hkgd_plat_rank = ?, hkgd_rank = ?, name = ?, creator = ?, verifier = ?, level_id = ?,
          description = ?, thumbnail = ?, song_id = ?, song_name = ?, tags = ?, date_added = ?, pack = ?, difficulty = ?
        WHERE id = ?
      `).bind(safe(hkgdPlatRank === '' || hkgdPlatRank == null ? null : hkgdPlatRank), safe(hkgdRank), safe(name), safe(creator), safe(verifier), safe(levelId),
        safe(description), safe(thumbnail), safe(songId), safe(songName),
        JSON.stringify(tags || []), safe(dateAdded), safe(pack), safe(difficulty), c.req.param('id')).run();
      notifyContentChanged(c.env);
      return c.json({ message: 'Platformer level updated successfully' });
    } catch (error) {
      console.error('Error updating platformer level:', error);
      return c.json({ error: 'Failed to update platformer level' }, 500);
    }
  });

  app.delete('/api/platformer-levels/:id', authenticateToken, async (c) => {
    try {
      const id = c.req.param('id');
      const plat = await c.env.DB.prepare('SELECT id, level_id FROM platformer_levels WHERE id = ?').bind(id).first() as any;
      if (!plat) return c.json({ error: 'Platformer level not found' }, 404);
      const gameId = String(plat.level_id || '');
      await c.env.DB.prepare('DELETE FROM platformer_records WHERE level_id = ?').bind(id).run();
      if (gameId) {
        await c.env.DB.prepare(
          "UPDATE pending_submissions SET status = 'deleted' WHERE is_platformer = 1 AND (level_id = ? OR level_id = ?) AND status IN ('pending', 'approved')"
        ).bind(id, gameId).run();
      } else {
        await c.env.DB.prepare(
          "UPDATE pending_submissions SET status = 'deleted' WHERE is_platformer = 1 AND level_id = ? AND status IN ('pending', 'approved')"
        ).bind(id).run();
      }
      await c.env.DB.prepare('DELETE FROM platformer_levels WHERE id = ?').bind(id).run();
      notifyContentChanged(c.env);
      return c.json({ message: 'Platformer level deleted successfully' });
    } catch (error) {
      console.error('Error deleting platformer level:', error);
      return c.json({ error: 'Failed to delete platformer level' }, 500);
    }
  });

  // ── Platformer Rank Placement (insert with shift) ────

  app.post('/api/platformer-levels/:id/rank', authenticateToken, async (c) => {
    try {
      const id = c.req.param('id');
      const body = await c.req.json();
      const raw = body.rank;
      const newRank = raw == null || raw === '' ? null : parseInt(raw);
      if (newRank != null && (!Number.isFinite(newRank) || newRank < 1)) return c.json({ error: 'Rank must be a positive integer or empty' }, 400);

      const level = await c.env.DB.prepare('SELECT id, hkgd_plat_rank FROM platformer_levels WHERE id = ?').bind(id).first() as any;
      if (!level) return c.json({ error: 'Platformer level not found' }, 404);
      const oldRank = level.hkgd_plat_rank != null ? Number(level.hkgd_plat_rank) : null;
      if (oldRank === newRank) return c.json({ message: 'Rank unchanged' });

      await applyRankWithShift(c.env.DB, id, newRank);
      notifyContentChanged(c.env);
      return c.json({ message: newRank == null ? 'Level unranked (shifted).' : `Rank placed at ${newRank} (shifted).` });
    } catch (error) {
      console.error('Error placing platformer rank:', error);
      return c.json({ error: 'Failed to place platformer rank', details: error instanceof Error ? error.message : 'Unknown error' }, 500);
    }
  });

  // ── Platformer Records ───────────────────────────────

  app.post('/api/platformer-levels/:levelId/records', authenticateToken, async (c) => {
    try {
      const body = await c.req.json();
      let points: number | null = null;
      const level = await c.env.DB.prepare('SELECT id, hkgd_plat_rank FROM platformer_levels WHERE id = ?').bind(c.req.param('levelId')).first();
      if (level && (level as any).hkgd_plat_rank) {
        const totalLevelsResult = await c.env.DB.prepare('SELECT COUNT(*) as count FROM platformer_levels WHERE hkgd_plat_rank IS NOT NULL').first();
        points = computePoints((level as any).hkgd_plat_rank, (totalLevelsResult as any)?.count || 0);
      }

      const result = await c.env.DB.prepare(`
        INSERT INTO platformer_records (level_id, player, date, video_url, fps, cbf, attempts, points)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `).bind(c.req.param('levelId'), safe(body.player), safe(body.date), safe(body.videoUrl || body.video_url),
        safe(body.fps), body.cbf ? 1 : 0, safe(body.attempts), safe(points)).run();

      notifyContentChanged(c.env);
      return c.json({ message: 'Platformer record added successfully', id: result.meta.last_row_id, points }, 201);
    } catch (error) {
      console.error('Error adding platformer record:', error);
      return c.json({ error: 'Failed to add platformer record' }, 500);
    }
  });

  app.put('/api/platformer-records/:recordId', authenticateToken, async (c) => {
    try {
      const data = await c.req.json();
      const recordId = c.req.param('recordId');
      const updates: string[] = [];
      const values: any[] = [];
      const fields = ['player', 'date', 'video_url', 'fps', 'cbf', 'attempts', 'points'];
      const dataMap: any = { player: data.player, date: data.date, video_url: data.videoUrl, fps: data.fps, cbf: data.cbf ? 1 : 0, attempts: data.attempts, points: data.points };
      for (const field of fields) { if (dataMap[field] !== undefined) { updates.push(`${field} = ?`); values.push(dataMap[field]); } }
      if (updates.length === 0) return c.json({ error: 'No fields to update' }, 400);
      values.push(parseInt(recordId));
      const result = await c.env.DB.prepare(`UPDATE platformer_records SET ${updates.join(', ')} WHERE id = ?`).bind(...values).run();
      if (result.meta.changes === 0) return c.json({ error: 'Platformer record not found' }, 404);
      return c.json({ message: 'Platformer record updated successfully' });
    } catch (error) {
      console.error('Error updating platformer record:', error);
      return c.json({ error: 'Failed to update platformer record', details: error instanceof Error ? error.message : 'Unknown error' }, 500);
    }
  });

  app.delete('/api/platformer-records/:recordId', authenticateToken, async (c) => {
    try {
      const recordId = parseInt(c.req.param('recordId'));
      const record = await c.env.DB.prepare('SELECT level_id, player FROM platformer_records WHERE id = ?').bind(recordId).first() as any;
      if (!record) return c.json({ error: 'Platformer record not found' }, 404);
      const plat = await c.env.DB.prepare('SELECT level_id FROM platformer_levels WHERE id = ?').bind(record.level_id).first() as any;
      const gameId = String(plat?.level_id || '');
      await c.env.DB.prepare('DELETE FROM platformer_records WHERE id = ?').bind(recordId).run();
      if (gameId) {
        await c.env.DB.prepare(`
          UPDATE pending_submissions SET status = 'deleted'
          WHERE status = 'approved' AND is_platformer = 1 AND (level_id = ? OR level_id = ?)
            AND (submitted_by = ? OR JSON_EXTRACT(record_data, '$.player') = ?)
        `).bind(record.level_id, gameId, record.player, record.player).run();
      } else {
        await c.env.DB.prepare(`
          UPDATE pending_submissions SET status = 'deleted'
          WHERE status = 'approved' AND is_platformer = 1 AND level_id = ?
            AND (submitted_by = ? OR JSON_EXTRACT(record_data, '$.player') = ?)
        `).bind(record.level_id, record.player, record.player).run();
      }
      // Deleting the last record must not delete the level itself.
      return c.json({ message: 'Platformer record deleted successfully' });
    } catch (error) {
      console.error('Error deleting platformer record:', error);
      return c.json({ error: 'Failed to delete platformer record' }, 500);
    }
  });

  // ── Platformer Sync Details ──────────────────────────

  app.post('/api/platformer-levels/sync-details', authenticateToken, async (c: any) => {
    try {
      const levels = await c.env.DB.prepare(`
        SELECT id, level_id, name, creator, verifier, thumbnail, song_id, song_name
        FROM platformer_levels ORDER BY hkgd_plat_rank ASC, hkgd_rank ASC LIMIT 30
      `).all();
      const updates: any[] = [];
      const updateStmts: any[] = [];
      for (const level of (levels.results || [])) {
        try {
          const full = await fetchGdLevelFull(level.level_id);
          if (full) {
            const rec = Array.isArray(full.records) ? full.records[0] : null;
            const updatesObj: any = {};
            const creator = full.cache_username || rec?.cached_user_info?.username;
            if (creator && creator !== level.creator) updatesObj.creator = creator;
            const newThumbnail = `https://levelthumbs.prevter.me/thumbnail/${level.level_id}`;
            if (newThumbnail !== level.thumbnail) updatesObj.thumbnail = newThumbnail;

            const { songId, songName } = extractGdSongInfo(full);
            const currentSongId = level.song_id != null ? String(level.song_id) : '';
            if (songId !== null && songId !== currentSongId) {
              updatesObj.song_id = songId;
              if (songName) updatesObj.song_name = songName;
              else if (level.song_name) updatesObj.song_name = null;
            } else if (songName && songName !== level.song_name) {
              updatesObj.song_name = songName;
            }

            if (Object.keys(updatesObj).length > 0) {
              const setClause = Object.keys(updatesObj).map(k => `${k} = ?`).join(', ');
              updateStmts.push(c.env.DB.prepare(`UPDATE platformer_levels SET ${setClause} WHERE id = ?`).bind(...Object.values(updatesObj), level.id));
              updates.push({ id: level.id, name: level.name, changes: updatesObj });
            }
          } else {
            await new Promise(r => setTimeout(r, 20));
          }
        } catch (err) { console.error(`Failed to fetch ${level.name}:`, err); }
      }
      if (updateStmts.length) await c.env.DB.batch(updateStmts);
      return c.json({ success: true, message: `Synced details for ${updates.length} platformer levels`, updatedLevels: updates.length, details: updates.slice(0, 10) });
    } catch (error) {
      console.error('Platformer level details sync error:', error);
      return c.json({ error: 'Failed to sync platformer level details', details: error instanceof Error ? error.message : 'Unknown error' }, 500);
    }
  });

  // ── Bulk Import Platformer Levels ────────────────────

  app.post('/api/platformer-levels/bulk-import', authenticateToken, async (c: any) => {
    try {
      const levels = await c.req.json();
      if (!Array.isArray(levels)) return c.json({ error: 'Expected array of levels' }, 400);
      const results: any[] = [];
      const errors: string[] = [];

      for (const levelData of levels) {
        try {
          const { name, levelId, hkgdRank, hkgdPlatRank, creator, records } = levelData;
          const id = `plat-${levelId}`;
          const existing = await c.env.DB.prepare('SELECT id FROM platformer_levels WHERE id = ?').bind(id).first();
          if (existing) { results.push({ name, status: 'skipped', reason: 'already exists' }); continue; }

          let details: any = null;
          try { details = await fetchGdLevelFull(levelId); } catch {}
          const { songId, songName } = extractGdSongInfo(details);

          await c.env.DB.prepare(`
            INSERT INTO platformer_levels (id, hkgd_plat_rank, hkgd_rank, name, creator, verifier, level_id, thumbnail, song_id, song_name, tags, date_added)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          `).bind(id, hkgdPlatRank ?? hkgdRank, hkgdRank, details?.cache_level_name || name, details?.cache_username || creator || 'Unknown',
            details?.cache_username || creator || 'Unknown', levelId,
            `https://levelthumbs.prevter.me/thumbnail/${levelId}`,
            songId, songName,
            JSON.stringify(['Platformer']), new Date().toISOString()).run();

          if (records && Array.isArray(records)) {
            for (const record of records) {
              await c.env.DB.prepare(`
                INSERT INTO platformer_records (id, level_id, player, date, video_url, fps, cbf)
                VALUES (?, ?, ?, ?, ?, ?, ?)
              `).bind(`plat-rec-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`, id, record.player, record.date, record.videoUrl || null, record.fps || 60, record.cbf || false).run();
            }
          }
          results.push({ name, status: 'added', hkgdRank });
        } catch (err) { errors.push(`${levelData.name}: ${err instanceof Error ? err.message : 'Unknown error'}`); }
      }
      return c.json({ success: true, message: `Imported ${results.filter(r => r.status === 'added').length} levels`, results: results.slice(0, 20), errors: errors.slice(0, 10) });
    } catch (error) {
      console.error('Bulk import error:', error);
      return c.json({ error: 'Failed to bulk import', details: error instanceof Error ? error.message : 'Unknown error' }, 500);
    }
  });

  // ── Platformer Level Sync ────────────────────────────

  app.post('/api/platformer-levels/sync', authenticateToken, async (c: any) => {
    try {
      const levels = await c.env.DB.prepare('SELECT id, level_id, name, hkgd_plat_rank FROM platformer_levels ORDER BY hkgd_plat_rank ASC').all();
      let updated = 0;
      const updateStmts: any[] = [];
      for (const level of (levels.results || [])) {
        try {
          const full = await fetchGdLevelFull(level.level_id);
          if (full) {
            const rec = Array.isArray(full.records) ? full.records[0] : null;
            const { songId, songName } = extractGdSongInfo(full);
            const creator = full.cache_username || rec?.cached_user_info?.username || 'Unknown';
            updateStmts.push(c.env.DB.prepare(`UPDATE platformer_levels SET name = ?, creator = ?, verifier = ?, thumbnail = ?, song_id = ?, song_name = ? WHERE id = ?`)
              .bind(full.cache_level_name || level.name, creator, creator,
                `https://levelthumbs.prevter.me/thumbnail/${level.level_id}`,
                songId, songName, level.id));
            updated++;
          } else {
            await new Promise(r => setTimeout(r, 20));
          }
        } catch {}
      }
      const BATCH = 80;
      for (let i = 0; i < updateStmts.length; i += BATCH) {
        await c.env.DB.batch(updateStmts.slice(i, i + BATCH));
      }
      return c.json({ success: true, message: `Synced ${updated} platformer levels` });
    } catch (error) {
      console.error('Platformer sync error:', error);
      return c.json({ error: 'Failed to sync platformer levels' }, 500);
    }
  });
}

// Place a platformer level at a rank with insert semantics: all levels at/above
// the target rank shift down by one, and the moved level's old slot is closed.
export async function applyRankWithShift(db: D1Database, id: string, newRank: number | null) {
  const level = await db.prepare('SELECT hkgd_plat_rank FROM platformer_levels WHERE id = ?').bind(id).first() as any;
  if (!level) return;
  const oldRank = level.hkgd_plat_rank != null ? Number(level.hkgd_plat_rank) : null;
  if (oldRank === newRank) return;

  const stmts: D1PreparedStatement[] = [];
  if (oldRank != null) {
    stmts.push(db.prepare('UPDATE platformer_levels SET hkgd_plat_rank = hkgd_plat_rank - 1 WHERE hkgd_plat_rank > ? AND id != ?').bind(oldRank, id));
  }
  if (newRank != null) {
    stmts.push(db.prepare('UPDATE platformer_levels SET hkgd_plat_rank = hkgd_plat_rank + 1 WHERE hkgd_plat_rank >= ? AND id != ?').bind(newRank, id));
    stmts.push(db.prepare('UPDATE platformer_levels SET hkgd_plat_rank = ? WHERE id = ?').bind(newRank, id));
  } else {
    stmts.push(db.prepare('UPDATE platformer_levels SET hkgd_plat_rank = NULL WHERE id = ?').bind(id));
  }
  await db.batch(stmts);
}
