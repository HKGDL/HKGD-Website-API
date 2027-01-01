// Geometry Dash official soundtrack names, indexed by audio track id.
export const GD_TRACKS = [
  'Stereo Madness', 'Back on Track', 'Polargeist', 'Dry Out', 'Base After Base',
  "Can't Let Go", 'Jumper', 'Time Machine', 'Cycles', 'xStep',
  'Clutterfunk', 'Electroman Adventures', 'Clubstep', 'Electrodynamix', 'Hexagon Force',
  'Blast Processing', 'Theory of Everything', 'Theory of Everything 2', 'Geometric Dominator', 'Deadlocked',
  'Fingerdash', 'Dash'
];

export function extractGdSongInfo(level: any): { songId: string | null; songName: string | null } {
  if (!level) return { songId: null, songName: null };
  const rec = Array.isArray(level.records) ? level.records[0] : null;
  const song = rec?.song;
  const cacheSongId = Number(level.cache_song_id ?? 0);
  const cacheAudiotrack = Number(level.cache_audiotrack ?? 0);

  let songId: string | null = null;
  if (cacheSongId > 0) songId = String(cacheSongId);
  else if (Number(song?.online_id) > 0) songId = String(song.online_id);
  else if (cacheAudiotrack > 0) songId = String(-cacheAudiotrack);

  let songName: string | null = null;
  if (song?.song_name) {
    songName = song.artist_name ? `${song.song_name} by ${song.artist_name}` : String(song.song_name);
  } else if (cacheAudiotrack > 0 && GD_TRACKS[cacheAudiotrack - 1]) {
    songName = GD_TRACKS[cacheAudiotrack - 1];
  }

  return { songId, songName };
}

export async function fetchGdLevelFull(levelId: string | number | null | undefined): Promise<any | null> {
  if (levelId === null || levelId === undefined || levelId === '') return null;
  try {
    const res = await fetch(`https://history.geometrydash.eu/api/v1/level/${encodeURIComponent(String(levelId))}/`);
    if (!res.ok) return null;
    const data = await res.json();
    return data && typeof data === 'object' ? data : null;
  } catch {
    return null;
  }
}
