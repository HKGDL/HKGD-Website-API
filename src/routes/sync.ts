import { Hono } from 'hono';
import { Bindings } from '../types';
import { authenticateToken } from '../helpers/auth';
import { renumberHkgdRanks } from '../helpers/cron';
import { notifyContentChanged } from '../helpers/indexnow';
import { invalidateLevelsCache } from './levels';
import { extractGdSongInfo, fetchGdLevelFull } from '../helpers/gd';
import { normalizeDate } from '../helpers/utils';

const SYNC_DETAILS_MAX_BATCH = 20;

export function registerSyncRoutes(app: Hono<{ Bindings: Bindings }>) {
  // ── AREDL Sync ───────────────────────────────────────

  app.post('/api/aredl-sync', authenticateToken, async (c: any) => {
    try {
      const body = await c.req.json().catch(() => ({}));
      let aredlLevels: any[] = body.aredlLevels;

      if (!aredlLevels || !aredlLevels.length) {
        return c.json({ error: 'No AREDL data provided. The browser must fetch AREDL data and send it here.' }, 400);
      }

      const currentLevels = await c.env.DB.prepare('SELECT id, name, aredl_rank as aredlRank FROM levels').all();
      const levelMap = new Map<string, { id: string; name: string; oldRank: number | null }>();
      for (const level of (currentLevels.results || [])) {
        levelMap.set((level as any).name.toLowerCase().trim(), {
          id: (level as any).id, name: (level as any).name, oldRank: (level as any).aredlRank,
        });
      }

      const aredlDataMap = new Map<string, any>();
      for (const aredlLevel of aredlLevels) {
        const name = aredlLevel.name?.toLowerCase().trim();
        if (name) aredlDataMap.set(name, aredlLevel);
      }

      let updatedCount = 0;
      const updateStmts: any[] = [];
      for (const [name, levelInfo] of levelMap) {
        const aredlData = aredlDataMap.get(name);
        if (aredlData) {
          updateStmts.push(c.env.DB.prepare(`
            UPDATE levels SET aredl_rank = ?, edel_enjoyment = ?, nlw_tier = ?, gddl_tier = ? WHERE id = ?
          `).bind(aredlData.position || aredlData.rank, aredlData.edel_enjoyment ?? null, aredlData.nlw_tier ?? null, aredlData.gddl_tier ?? null, levelInfo.id));
          updatedCount++;
        }
      }
      const BATCH = 80;
      for (let i = 0; i < updateStmts.length; i += BATCH) {
        await c.env.DB.batch(updateStmts.slice(i, i + BATCH));
      }

      // Ranked levels by AREDL rank first, then unranked levels at the bottom.
      await renumberHkgdRanks(c.env.DB);

      const today = new Date();
      const dateStr = `${today.getFullYear().toString().slice(-2)}/${String(today.getMonth() + 1).padStart(2, '0')}/${String(today.getDate()).padStart(2, '0')}`;
      await c.env.DB.prepare(`
        INSERT INTO changelog (id, date, level_name, level_id, change_type, description, list_type)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `).bind(`sync-${Date.now()}`, dateStr, 'AREDL Sync', 'system', 'sync', `AREDL sync completed. Updated ${updatedCount} level rankings.`, 'classic').run();

      notifyContentChanged(c.env);
      await invalidateLevelsCache();
      return c.json({ success: true, message: `Synced ${updatedCount} levels with AREDL`, updatedLevels: updatedCount });
    } catch (error) {
      console.error('AREDL sync error:', error);
      return c.json({ error: 'Failed to sync with AREDL', details: error instanceof Error ? error.message : 'Unknown error' }, 500);
    }
  });

  // ── Google Sheets Sync ───────────────────────────────

  app.post('/api/google-sheets/sync', authenticateToken, async (c: any) => {
    try {
      const apiKey = c.env.GOOGLE_SHEETS_API_KEY;
      const spreadsheetId = c.env.GOOGLE_SHEET_ID;
      const sheetRange = c.env.GOOGLE_SHEET_RANGE || "'Classic Demon'!A1:GX2000";
      if (!apiKey || !spreadsheetId) return c.json({ error: 'Google Sheets not configured' }, 500);

      const url = `https://sheets.googleapis.com/v4/spreadsheets/${spreadsheetId}/values/${encodeURIComponent(sheetRange)}?key=${apiKey}`;
      const response = await fetch(url);
      if (!response.ok) return c.json({ error: 'Failed to fetch sheet data', details: await response.text() }, 500);
      const rows = (await response.json() as any).values || [];
      if (rows.length < 2) return c.json({ error: 'No data found' }, 400);

      const existingLevels = await c.env.DB.prepare('SELECT id, level_id as gameId, name, aredl_rank as aredlRank FROM levels').all();
      type LevelRef = { id: string; gameId?: string | null; name?: string | null };
      const levelByGameId = new Map<string, LevelRef>();
      const levelByName = new Map<string, LevelRef>();
      const levelById = new Map<string, LevelRef>();
      for (const l of (existingLevels.results || [])) {
        const ref: LevelRef = { id: (l as any).id, gameId: (l as any).gameId, name: (l as any).name };
        if (ref.gameId) levelByGameId.set(String(ref.gameId), ref);
        if (ref.name) levelByName.set(String(ref.name).toLowerCase(), ref);
        levelById.set(ref.id, ref);
      }

      const allRecords = await c.env.DB.prepare('SELECT level_id, player, date FROM records').all();
      const existingRecordSet = new Set((allRecords.results || []).map((r: any) => {
        const normalized = normalizeDate(r.date) || r.date;
        return `${r.level_id}|${(r.player || '').toLowerCase()}|${normalized}`;
      }));

      const dNow = new Date();
      const now = `${dNow.getFullYear().toString().slice(-2)}/${String(dNow.getMonth() + 1).padStart(2, '0')}/${String(dNow.getDate()).padStart(2, '0')}`;
      const newLevels: { id: string; gameId: string; name: string; aredlRank: number | null; hkgdRank: number | null; inserted: boolean }[] = [];
      const recordsToInsert: { levelId: string; player: string; date: string; videoUrl: string | null; fps: number | null }[] = [];
      const rankUpdates: { id: string; hkgdRank: number; aredlRank: number | null }[] = [];
      const seenRankLevelIds = new Set<string>();

      for (const row of rows.slice(1)) {
        if (row.length < 5) continue;
        const placement = row[0]?.toString().trim();
        const gameId = row[2]?.toString().trim();
        const levelName = row[3]?.toString().trim();
        if (!gameId || !levelName) continue;
        const victorsRaw = row[4]?.toString().trim();
        if (!victorsRaw || !/^\d+$/.test(victorsRaw) || parseInt(victorsRaw, 10) < 1) continue;

        const placementNum = placement && !isNaN(Number(placement)) ? parseInt(placement, 10) : null;
        const nameKey = levelName.toLowerCase();

        // Match by game ID first, then by name (so a renamed/re-IDed level
        // still resolves to the existing database row instead of an orphan).
        let target = levelByGameId.get(gameId) || levelByName.get(nameKey) || levelById.get(gameId);
        if (!target) {
          const ref: LevelRef = { id: gameId, gameId, name: levelName };
          newLevels.push({ id: gameId, gameId, name: levelName, aredlRank: placementNum, hkgdRank: placementNum, inserted: false });
          levelByGameId.set(gameId, ref);
          levelByName.set(nameKey, ref);
          levelById.set(gameId, ref);
          target = ref;
        } else if (placementNum !== null && !seenRankLevelIds.has(target.id)) {
          // Only update existing levels; newly inserted levels already carry their placement.
          const isNew = newLevels.some(l => l.id === target!.id);
          if (!isNew) {
            rankUpdates.push({ id: target.id, hkgdRank: placementNum, aredlRank: placementNum });
            seenRankLevelIds.add(target.id);
          }
        } else if (placementNum !== null) {
          // Duplicate row for the same level; keep the first placement.
        }

        const dbId = target.id;
        for (let pi = 0; pi < 50; pi++) {
          const base = 5 + pi * 4;
          if (base >= row.length) break;
          const date = row[base]?.toString().trim();
          const player = row[base + 1]?.toString().trim();
          if (!date || !player) continue;
          const normalizedDate = normalizeDate(date);
          if (!normalizedDate) continue;
          const video = (base + 2 < row.length) ? row[base + 2]?.toString().trim() : '';
          const fpsRaw = (base + 3 < row.length) ? row[base + 3]?.toString().trim() : '';
          const dedupKey = `${dbId}|${player.toLowerCase()}|${normalizedDate}`;
          if (!existingRecordSet.has(dedupKey)) {
            const fps = fpsRaw && fpsRaw !== '/' ? parseInt(fpsRaw.replace(/[^0-9]/g, '')) || null : null;
            const videoUrl = video && video !== '/' && video.length > 0 ? video : null;
            recordsToInsert.push({ levelId: dbId, player, date: normalizedDate, videoUrl, fps });
            existingRecordSet.add(dedupKey);
          }
        }
      }

      let addedLevels = 0;
      if (newLevels.length) {
        const insertStmts = newLevels.map(l => c.env.DB.prepare(`
          INSERT OR IGNORE INTO levels (id, hkgd_rank, aredl_rank, name, creator, verifier, level_id, tags, date_added)
          VALUES (?, ?, ?, ?, '', '', ?, ?, ?)
        `).bind(l.id, l.hkgdRank ?? 0, l.aredlRank, l.name, l.gameId, JSON.stringify(l.aredlRank ? ['Overall'] : []), now));
        const results = await c.env.DB.batch(insertStmts);
        addedLevels = results.reduce((sum: number, r: any) => sum + (r?.meta?.changes || 0), 0);
      }

      let updatedRanks = 0;
      if (rankUpdates.length) {
        const rankStmts = rankUpdates.map(r => c.env.DB.prepare(`
          UPDATE levels SET hkgd_rank = ?, aredl_rank = ? WHERE id = ?
        `).bind(r.hkgdRank, r.aredlRank, r.id));
        for (let i = 0; i < rankStmts.length; i += 80) {
          const results = await c.env.DB.batch(rankStmts.slice(i, i + 80));
          updatedRanks += results.reduce((sum: number, r: any) => sum + (r?.meta?.changes || 0), 0);
        }
      }

      // Close gaps / resolve duplicate ranks after applying sheet placements.
      await renumberHkgdRanks(c.env.DB);

      let addedRecords = 0;
      const BATCH_SIZE = 80;
      for (let i = 0; i < recordsToInsert.length; i += BATCH_SIZE) {
        const chunk = recordsToInsert.slice(i, i + BATCH_SIZE);
        const stmts = chunk.map(r => c.env.DB.prepare(`
          INSERT INTO records (level_id, player, date, video_url, fps, cbf, attempts)
          VALUES (?, ?, ?, ?, ?, 0, NULL)
        `).bind(r.levelId, r.player, r.date, r.videoUrl, r.fps));
        try {
          const results = await c.env.DB.batch(stmts);
          addedRecords += results.reduce((sum: number, r: any) => sum + (r?.meta?.changes || 0), 0);
        } catch {
          for (const r of chunk) {
            try {
              await c.env.DB.prepare(`
                INSERT INTO records (level_id, player, date, video_url, fps, cbf, attempts)
                VALUES (?, ?, ?, ?, ?, 0, NULL)
              `).bind(r.levelId, r.player, r.date, r.videoUrl, r.fps).run();
              addedRecords++;
            } catch {}
          }
        }
      }

      const d = new Date();
      const dateStr = `${d.getFullYear().toString().slice(-2)}/${String(d.getMonth() + 1).padStart(2, '0')}/${String(d.getDate()).padStart(2, '0')}`;
      await c.env.DB.prepare(`
        INSERT INTO changelog (id, date, level_name, level_id, change_type, description, list_type)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `).bind(`gsheet-${Date.now()}`, dateStr, 'Google Sheets Sync', 'system', 'sync',
        `Added ${addedLevels} levels · Added ${addedRecords} records · Updated ${updatedRanks} ranks`, 'classic').run();

      notifyContentChanged(c.env);
      return c.json({ success: true, message: `Synced: ${addedLevels} levels, ${addedRecords} records, ${updatedRanks} ranks updated`, addedLevels, addedRecords, updatedRanks });
    } catch (error) {
      console.error('Google Sheets sync error:', error);
      return c.json({ error: 'Sync failed', details: error instanceof Error ? error.message : String(error) }, 500);
    }
  });

  // ── Sync Level Details ───────────────────────────────
  // Processes a bounded batch per request so Workers stay under subrequest
  // limits. The admin UI loops until `done` is true.

  app.post('/api/levels/sync-details', authenticateToken, async (c: any) => {
    try {
      const body = await c.req.json().catch(() => ({}));
      const offset = Math.max(0, parseInt(body.offset, 10) || 0);
      const limit = Math.min(SYNC_DETAILS_MAX_BATCH, Math.max(1, parseInt(body.limit, 10) || SYNC_DETAILS_MAX_BATCH));

      if (offset === 0) {
        await c.env.DB.prepare(`
          UPDATE levels SET thumbnail = 'https://levelthumbs.prevter.me/thumbnail/' || level_id
          WHERE level_id IS NOT NULL AND level_id != ''
        `).run();
      }

      let aredlMap: Record<string, any> = {};
      try {
        const aredlRes = await fetch('https://api.aredl.net/v2/api/aredl/levels?page=1&limit=2000');
        if (aredlRes.ok) {
          const aredlData = await aredlRes.json() as any[];
          for (const l of aredlData) {
            if (l.level_id) aredlMap[String(l.level_id)] = { song: l.song, description: l.description };
          }
        }
      } catch (e) { console.error('AREDL fetch failed:', e); }

      const totalRow = await c.env.DB.prepare(
        "SELECT COUNT(*) as cnt FROM levels WHERE level_id IS NOT NULL AND level_id != ''"
      ).first() as any;
      const total = totalRow?.cnt || 0;

      const levels = await c.env.DB.prepare(`
        SELECT id, level_id, name, creator, verifier, thumbnail, song_id, song_name, description
        FROM levels
        WHERE level_id IS NOT NULL AND level_id != ''
        ORDER BY hkgd_rank ASC, id ASC
        LIMIT ? OFFSET ?
      `).bind(limit, offset).all();

      const levelList = levels.results || [];
      const updates: any[] = [];
      const updateStmts: any[] = [];

      for (const level of levelList) {
        const updatesObj: any = {};

        const full = await fetchGdLevelFull(level.level_id);
        if (full) {
          const rec = Array.isArray(full.records) ? full.records[0] : null;
          const creator = full.cache_username || rec?.cached_user_info?.username;
          if (creator && creator !== level.creator) {
            updatesObj.creator = creator;
          }

          const { songId, songName } = extractGdSongInfo(full);
          const currentSongId = level.song_id != null ? String(level.song_id) : '';
          if (songId !== null && songId !== currentSongId) {
            updatesObj.song_id = songId;
            if (songName) updatesObj.song_name = songName;
            else if (level.song_name) updatesObj.song_name = null;
          } else if (songName && songName !== level.song_name) {
            updatesObj.song_name = songName;
          }
        } else {
          await new Promise(r => setTimeout(r, 20));
        }

        const aredl = aredlMap[String(level.level_id)];
        if (aredl) {
          const currentSongId = updatesObj.song_id ?? (level.song_id != null ? String(level.song_id) : '');
          if (aredl.song !== undefined && aredl.song !== null && String(aredl.song) !== '' && String(aredl.song) !== currentSongId) {
            updatesObj.song_id = String(aredl.song);
          }
          if (aredl.description && aredl.description !== level.description) {
            updatesObj.description = aredl.description;
          }
        }

        if (Object.keys(updatesObj).length > 0) {
          const setClause = Object.keys(updatesObj).map(k => `${k} = ?`).join(', ');
          updateStmts.push(c.env.DB.prepare(`UPDATE levels SET ${setClause} WHERE id = ?`).bind(...Object.values(updatesObj), level.id));
          updates.push({ id: level.id, name: level.name, changes: updatesObj });
        }
      }

      if (updateStmts.length) {
        await c.env.DB.batch(updateStmts);
      }

      const updatedSongs = updates.filter(u => u.changes.song_id).length;
      const updatedDescs = updates.filter(u => u.changes.description).length;
      const processed = levelList.length;
      const nextOffset = offset + processed;
      const done = processed === 0 || nextOffset >= total;

      return c.json({
        success: true,
        message: done
          ? `Synced details: ${updatedSongs} song(s), ${updatedDescs} description(s) updated in final batch.`
          : `Processed ${nextOffset} / ${total} levels...`,
        updatedLevels: updates.length,
        updatedSongs,
        updatedDescs,
        processed,
        total,
        done,
        nextOffset: done ? null : nextOffset,
        details: updates.slice(0, 10)
      });
    } catch (error) {
      console.error('Level details sync error:', error);
      return c.json({ error: 'Failed to sync level details', details: error instanceof Error ? error.message : 'Unknown error' }, 500);
    }
  });

  // ── Fix Song Names ───────────────────────────────────

  app.post('/api/admin/fix-song-names', authenticateToken, async (c: any) => {
    try {
      const { batchSize = 10 } = await c.req.json().catch(() => ({}));
      const size = Math.min(20, Math.max(1, parseInt(batchSize, 10) || 10));
      const missing = await c.env.DB.prepare(
        `SELECT id, level_id, name, song_id, song_name FROM levels
         WHERE level_id IS NOT NULL AND level_id != ''
           AND (song_name IS NULL OR song_name = '' OR song_name = 'Newgrounds')
         LIMIT ?`
      ).bind(size).all();
      const levels = missing.results || [];
      const remainingRow = await c.env.DB.prepare(
        `SELECT COUNT(*) as cnt FROM levels
         WHERE level_id IS NOT NULL AND level_id != ''
           AND (song_name IS NULL OR song_name = '' OR song_name = 'Newgrounds')`
      ).first() as any;
      const remainingBefore = remainingRow?.cnt || 0;
      if (levels.length === 0) return c.json({ done: true, fixed: 0, remaining: 0 });

      let fixed = 0;
      const results: any[] = [];
      for (const level of levels) {
        try {
          const full = await fetchGdLevelFull(level.level_id);
          if (!full) {
            results.push({ name: level.name, status: 'level lookup failed' });
            continue;
          }
          const { songId, songName } = extractGdSongInfo(full);
          if (songName) {
            await c.env.DB.prepare('UPDATE levels SET song_name = ?, song_id = COALESCE(?, song_id) WHERE id = ?')
              .bind(songName, songId, level.id).run();
            fixed++;
            results.push({ name: level.name, songName, status: 'ok' });
          } else {
            results.push({ name: level.name, status: 'no song name in response' });
          }
        } catch (err) {
          results.push({ name: level.name, status: String(err) });
        }
      }

      const totalRemaining = await c.env.DB.prepare(
        `SELECT COUNT(*) as cnt FROM levels
         WHERE level_id IS NOT NULL AND level_id != ''
           AND (song_name IS NULL OR song_name = '' OR song_name = 'Newgrounds')`
      ).first() as any;
      const remaining = totalRemaining?.cnt || 0;

      return c.json({ done: remaining === 0, fixed, total: remainingBefore, remaining, results });
    } catch (error) {
      console.error('Fix song names error:', error);
      return c.json({ error: 'Failed' }, 500);
    }
  });
}
