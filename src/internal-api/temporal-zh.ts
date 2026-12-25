/**
 * Deterministic Chinese & English natural temporal intent parser for Phase 2.
 *
 * Inspired by Hindsight's `chinese_temporal_periods.py` and integrated with
 * GBrain's existing `src/core/search/time-range.ts`. Converts local calendar
 * windows in `timezone` (default `Asia/Shanghai`) into exact UTC ISO bounds
 * for SQL pushdown, while stripping temporal cues from `semantic_query` so
 * time words do not pollute lexical/vector keyword matching.
 */

import { opError } from '../core/ops/contract.ts';
import { parseQueryTimeRange } from '../core/search/time-range.ts';
import type { ConsolidationScale, TemporalWindowMeta } from './types.ts';

export const DEFAULT_TIMEZONE = 'Asia/Shanghai';

const TRAD_TO_SIMP: Record<string, string> = {
  '週': '周',
  '禮': '礼',
  '個': '个',
  '兩': '两',
  '幾': '几',
  '後': '后',
  '這': '这',
  '過': '过',
  '來': '来',
  '現': '现',
  '倆': '俩',
  '內': '内',
  '間': '间',
  '當': '当',
  '複': '复',
  '盤': '盘',
  '斷': '断',
  '決': '决',
  '訓': '训',
  '驗': '验',
  '記': '记',
  '錄': '录',
  '總': '总',
  '結': '结',
};

const CN_DIGIT: Record<string, number> = {
  '零': 0, '〇': 0, '一': 1, '二': 2, '两': 2, '俩': 2,
  '三': 3, '四': 4, '五': 5, '六': 6, '七': 7, '八': 8, '九': 9,
};

const DAY_MS = 86_400_000;

export function validateTimezone(raw?: unknown): string {
  const tz = typeof raw === 'string' && raw.trim() ? raw.trim() : DEFAULT_TIMEZONE;
  try {
    new Intl.DateTimeFormat('en-CA', { timeZone: tz }).format(new Date(0));
    return tz;
  } catch {
    throw opError('invalid_params', `Invalid IANA timezone "${tz}".`, `Pass a valid timezone such as "${DEFAULT_TIMEZONE}" or "UTC".`);
  }
}

export function normalizeChineseTemporalText(input: string): string {
  const nfkc = input.normalize('NFKC');
  let out = '';
  for (const ch of nfkc) out += TRAD_TO_SIMP[ch] ?? ch;
  return out;
}

export function parseChineseOrArabicInt(raw: string): number | null {
  const s = raw.trim();
  if (!s) return null;
  if (/^\d+$/.test(s)) {
    const n = Number.parseInt(s, 10);
    return Number.isSafeInteger(n) && n > 0 && n <= 366 ? n : null;
  }
  if (s === '半') return null;
  let total = 0;
  let current = 0;
  for (const ch of s) {
    if (ch in CN_DIGIT) {
      current = CN_DIGIT[ch]!;
    } else if (ch === '十') {
      total += (current || 1) * 10;
      current = 0;
    } else if (ch === '百') {
      total += (current || 1) * 100;
      current = 0;
    } else {
      return null;
    }
  }
  total += current;
  return total > 0 && total <= 366 ? total : null;
}

export interface LocalDateParts {
  year: number;
  month: number; // 1..12
  day: number; // 1..31
  hour: number;
  minute: number;
  second: number;
  ymd: string;
}

export function localDateParts(date: Date, timezone: string): LocalDateParts {
  const fmt = new Intl.DateTimeFormat('en-CA', {
    timeZone: timezone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23',
  });
  const map: Record<string, string> = {};
  for (const part of fmt.formatToParts(date)) {
    if (part.type !== 'literal') map[part.type] = part.value;
  }
  const year = Number(map.year);
  const month = Number(map.month);
  const day = Number(map.day);
  const hour = Number(map.hour === '24' ? '0' : map.hour);
  const minute = Number(map.minute);
  const second = Number(map.second);
  const ymd = `${String(year).padStart(4, '0')}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
  return { year, month, day, hour, minute, second, ymd };
}

/**
 * Convert a local wall-clock instant `(YYYY-MM-DD, hh:mm:ss.ms)` in `timezone`
 * to its exact UTC `Date` via 2-step offset convergence (handles DST cleanly).
 */
export function localWallClockToUtc(
  dayYmd: string,
  hour: number,
  minute: number,
  second: number,
  ms: number,
  timezone: string,
): Date {
  const [y, m, d] = dayYmd.split('-').map(Number) as [number, number, number];
  const naiveUtcMs = Date.UTC(y, m - 1, d, hour, minute, second, ms);
  let guess = naiveUtcMs;
  for (let i = 0; i < 2; i++) {
    const p = localDateParts(new Date(guess), timezone);
    const localAsUtcMs = Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second, ms);
    const offsetMs = localAsUtcMs - guess;
    guess = naiveUtcMs - offsetMs;
  }
  return new Date(guess);
}

export function localDayBoundsUtc(dayYmd: string, timezone: string): { startUtc: string; endUtc: string } {
  return {
    startUtc: localWallClockToUtc(dayYmd, 0, 0, 0, 0, timezone).toISOString(),
    endUtc: localWallClockToUtc(dayYmd, 23, 59, 59, 999, timezone).toISOString(),
  };
}

function addLocalDays(dayYmd: string, delta: number): string {
  const [y, m, d] = dayYmd.split('-').map(Number) as [number, number, number];
  return new Date(Date.UTC(y, m - 1, d) + delta * DAY_MS).toISOString().slice(0, 10);
}

function formatYmd(y: number, m: number, d: number): string {
  return new Date(Date.UTC(y, m - 1, d)).toISOString().slice(0, 10);
}

function monthLastDay(year: number, month1Based: number): number {
  return new Date(Date.UTC(year, month1Based, 0)).getUTCDate();
}

function mondayOfWeek(dayYmd: string): string {
  const [y, m, d] = dayYmd.split('-').map(Number) as [number, number, number];
  const dow = new Date(Date.UTC(y, m - 1, d)).getUTCDay();
  return addLocalDays(dayYmd, -((dow + 6) % 7));
}

function subtractLocalMonths(dayYmd: string, months: number): string {
  const [y, m, d] = dayYmd.split('-').map(Number) as [number, number, number];
  const idx = (y * 12 + (m - 1)) - months;
  const ty = Math.floor(idx / 12);
  const tm = (idx % 12) + 1;
  const td = Math.min(d, monthLastDay(ty, tm));
  return formatYmd(ty, tm, td);
}

function monthBoundsLocal(year: number, month1Based: number): { start: string; end: string } {
  const idx = year * 12 + (month1Based - 1);
  const ty = Math.floor(idx / 12);
  const tm = (idx % 12) + 1;
  return {
    start: formatYmd(ty, tm, 1),
    end: formatYmd(ty, tm, monthLastDay(ty, tm)),
  };
}

function quarterBoundsLocal(year: number, quarter1Based: number): { start: string; end: string; key: string } {
  const idx = year * 4 + (quarter1Based - 1);
  const ty = Math.floor(idx / 4);
  const tq = (idx % 4) + 1;
  const sm = (tq - 1) * 3 + 1;
  const em = sm + 2;
  return {
    start: formatYmd(ty, sm, 1),
    end: formatYmd(ty, em, monthLastDay(ty, em)),
    key: `${String(ty).padStart(4, '0')}-Q${tq}`,
  };
}

/**
 * Compute the natural calendar window (`day`, Monday-start `week`, `month`,
 * `quarter`, `year`) containing `ts` in `timezone`, with exact UTC bounds.
 */
export function calendarWindowForTimestamp(
  ts: Date,
  scale: ConsolidationScale,
  timezone: string,
): { windowKey: string; windowStartUtc: string; windowEndUtc: string; localStart: string; localEnd: string } {
  const p = localDateParts(ts, timezone);
  let windowKey: string;
  let localStart: string;
  let localEnd: string;

  if (scale === 'day') {
    windowKey = `day/${p.ymd}`;
    localStart = p.ymd;
    localEnd = p.ymd;
  } else if (scale === 'week') {
    const mon = mondayOfWeek(p.ymd);
    windowKey = `week/${mon}`;
    localStart = mon;
    localEnd = addLocalDays(mon, 6);
  } else if (scale === 'month') {
    const b = monthBoundsLocal(p.year, p.month);
    windowKey = `month/${p.ymd.slice(0, 7)}`;
    localStart = b.start;
    localEnd = b.end;
  } else if (scale === 'quarter') {
    const q = Math.ceil(p.month / 3);
    const b = quarterBoundsLocal(p.year, q);
    windowKey = `quarter/${b.key}`;
    localStart = b.start;
    localEnd = b.end;
  } else {
    windowKey = `year/${String(p.year).padStart(4, '0')}`;
    localStart = formatYmd(p.year, 1, 1);
    localEnd = formatYmd(p.year, 12, 31);
  }

  return {
    windowKey,
    windowStartUtc: localDayBoundsUtc(localStart, timezone).startUtc,
    windowEndUtc: localDayBoundsUtc(localEnd, timezone).endUtc,
    localStart,
    localEnd,
  };
}

function stripCueForSemanticQuery(originalNorm: string, matchStart: number, matchLen: number): string {
  const before = originalNorm.slice(0, matchStart);
  const after = originalNorm.slice(matchStart + matchLen);
  const combined = `${before} ${after}`
    .replace(/^[\s，。！？、；：,.;:的之]+/, '')
    .replace(/[\s，。！？、；：,.;:的之]+$/, '')
    .replace(/\s+/g, ' ')
    .trim();
  return combined;
}

function buildRangeMeta(
  originalQuery: string,
  cue: string,
  semanticQuery: string,
  localStart: string,
  localEnd: string,
  timezone: string,
  source: 'chinese_zh' | 'english_grammar',
): TemporalWindowMeta {
  return {
    cue,
    timezone,
    mode: 'calendar_range',
    local_start: localStart,
    local_end: localEnd,
    since_utc: localDayBoundsUtc(localStart, timezone).startUtc,
    until_utc: localDayBoundsUtc(localEnd, timezone).endUtc,
    semantic_query: semanticQuery,
    original_query: originalQuery,
    source,
  };
}

/**
 * Parse natural Chinese (and fallback English) temporal expressions into exact
 * UTC bounds + cleaned `semantic_query`. Returns `null` if no temporal cue found.
 */
export function parseTemporalIntent(
  query: string | undefined | null,
  opts: { timezone?: unknown; referenceTime?: Date | string } = {},
): TemporalWindowMeta | null {
  if (typeof query !== 'string' || !query.trim()) return null;
  const timezone = validateTimezone(opts.timezone);
  const refDate = opts.referenceTime instanceof Date
    ? opts.referenceTime
    : (typeof opts.referenceTime === 'string' && Number.isFinite(Date.parse(opts.referenceTime)))
      ? new Date(opts.referenceTime)
      : new Date();
  const refParts = localDateParts(refDate, timezone);
  const refDay = refParts.ymd;
  const norm = normalizeChineseTemporalText(query.trim());

  // 1. Relative count expression: "最近3次复盘", "近5次判断", "过去2次交易"
  const countRe = /(?:最近|近|过去)\s*([0-9一二两三四五六七八九十百]+)\s*次\s*(复盘|判断|反思|交易|总结|决策|教训|实验|记录)?/;
  const cm = countRe.exec(norm);
  if (cm) {
    const count = parseChineseOrArabicInt(cm[1]!);
    if (count !== null) {
      const topicHint = cm[2]?.trim() || undefined;
      const cue = cm[0]!;
      const semanticBase = stripCueForSemanticQuery(norm, cm.index, cue.length);
      const semanticQuery = semanticBase || topicHint || '';
      return {
        cue,
        timezone,
        mode: 'recent_count',
        recent_count: count,
        ...(topicHint ? { topic_hint: topicHint } : {}),
        semantic_query: semanticQuery,
        original_query: query.trim(),
        source: 'chinese_zh',
      };
    }
  }

  // 2. Rolling N days/weeks/months: "最近7天", "近两周", "过去3个月", "最近一周"
  const rollingRe = /(?:最近|近|过去)\s*([0-9一二两三四五六七八九十百]+)\s*个?\s*(天|日|周|星期|礼拜|月)/;
  const rm = rollingRe.exec(norm);
  if (rm) {
    const n = parseChineseOrArabicInt(rm[1]!);
    if (n !== null) {
      const unit = rm[2]!;
      const cue = rm[0]!;
      let localStart: string;
      if (unit === '天' || unit === '日') {
        localStart = addLocalDays(refDay, -(n - 1));
      } else if (unit === '月') {
        localStart = subtractLocalMonths(refDay, n);
      } else {
        localStart = addLocalDays(refDay, -(n * 7 - 1));
      }
      return buildRangeMeta(
        query.trim(),
        cue,
        stripCueForSemanticQuery(norm, rm.index, cue.length),
        localStart,
        refDay,
        timezone,
        'chinese_zh',
      );
    }
  }

  // 3. Fixed calendar Chinese periods (longest/most-specific patterns first).
  const fixedRules: Array<{ re: RegExp; range: () => { start: string; end: string } }> = [
    { re: /上个?季度|上季/, range: () => quarterBoundsLocal(refParts.year, Math.ceil(refParts.month / 3) - 1) },
    { re: /本季度|这季度|当季|本季/, range: () => quarterBoundsLocal(refParts.year, Math.ceil(refParts.month / 3)) },
    { re: /上个月|上月/, range: () => monthBoundsLocal(refParts.year, refParts.month - 1) },
    { re: /本月|这个月|当月/, range: () => monthBoundsLocal(refParts.year, refParts.month) },
    {
      re: /上周|上个周|上星期|上个星期|上礼拜|上个礼拜/,
      range: () => {
        const mon = mondayOfWeek(refDay);
        return { start: addLocalDays(mon, -7), end: addLocalDays(mon, -1) };
      },
    },
    {
      re: /本周|这周|这星期|本星期|这礼拜|本礼拜/,
      range: () => {
        const mon = mondayOfWeek(refDay);
        return { start: mon, end: addLocalDays(mon, 6) };
      },
    },
    { re: /去年|上年/, range: () => ({ start: formatYmd(refParts.year - 1, 1, 1), end: formatYmd(refParts.year - 1, 12, 31) }) },
    { re: /今年|本年/, range: () => ({ start: formatYmd(refParts.year, 1, 1), end: formatYmd(refParts.year, 12, 31) }) },
    { re: /前天/, range: () => { const d = addLocalDays(refDay, -2); return { start: d, end: d }; } },
    { re: /昨天|昨日/, range: () => { const d = addLocalDays(refDay, -1); return { start: d, end: d }; } },
    { re: /今天|今日|当天/, range: () => ({ start: refDay, end: refDay }) },
  ];

  for (const rule of fixedRules) {
    const m = rule.re.exec(norm);
    if (!m) continue;
    const { start, end } = rule.range();
    const cue = m[0]!;
    return buildRangeMeta(
      query.trim(),
      cue,
      stripCueForSemanticQuery(norm, m.index, cue.length),
      start,
      end,
      timezone,
      'chinese_zh',
    );
  }

  // 4. Fallback to GBrain's existing English temporal grammar (`src/core/search/time-range.ts`).
  const eng = parseQueryTimeRange(query.trim(), refDay);
  if (eng.range) {
    const cueIdx = query.trim().toLowerCase().indexOf(eng.range.cue.toLowerCase());
    const semanticQuery = cueIdx >= 0
      ? stripCueForSemanticQuery(query.trim(), cueIdx, eng.range.cue.length)
      : query.trim();
    return buildRangeMeta(
      query.trim(),
      eng.range.cue,
      semanticQuery,
      eng.range.start,
      eng.range.end,
      timezone,
      'english_grammar',
    );
  }

  return null;
}
