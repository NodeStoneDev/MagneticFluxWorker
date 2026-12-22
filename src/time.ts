/** ISO-8601 UTC timestamp used for API and DB wall-clock columns. */
export function isoFromMs(ms: number): string {
  return new Date(ms).toISOString();
}

export interface ParsedRfc3339 {
  /** Instant in epoch milliseconds (sub-millisecond digits are truncated). */
  epochMs: number;
  /** UTC date formatted exactly as YYYY-MM-DDTHH:MM:SSZ (fractional seconds truncated). */
  utcDate: string;
}

const RFC3339_RE =
  /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?([Zz]|[+-]\d{2}:\d{2})$/;

function daysInMonth(year: number, month: number): number {
  switch (month) {
    case 2:
      return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0 ? 29 : 28;
    case 4:
    case 6:
    case 9:
    case 11:
      return 30;
    default:
      return 31;
  }
}

/**
 * Strict RFC3339 parser for the NSCL `generateDate` field.
 *
 * Accepts `Z`/`z` or numeric offsets (`+HH:MM`/`-HH:MM`), optional fractional seconds,
 * and lowercase `t`/`z` like Go's time.RFC3339. Rejects impossible calendar dates
 * (2026-02-30), missing timezones, leap seconds, and out-of-range offsets.
 */
export function parseRfc3339(input: string): ParsedRfc3339 | null {
  const match = RFC3339_RE.exec(input);
  if (!match) return null;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const fraction = match[7] ?? "";
  const zone = match[8]!;

  if (month < 1 || month > 12) return null;
  if (day < 1 || day > daysInMonth(year, month)) return null;
  if (hour > 23 || minute > 59 || second > 59) return null;

  let offsetMinutes = 0;
  if (zone !== "Z" && zone !== "z") {
    const sign = zone[0] === "-" ? -1 : 1;
    const offsetHour = Number(zone.slice(1, 3));
    const offsetMinute = Number(zone.slice(4, 6));
    if (offsetHour > 23 || offsetMinute > 59) return null;
    offsetMinutes = sign * (offsetHour * 60 + offsetMinute);
  }

  const millis = fraction === "" ? 0 : Number((fraction + "000").slice(0, 3));

  // setUTCFullYear avoids Date.UTC's 0..99 => 1900..1999 year mapping.
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  date.setUTCHours(hour, minute, second, 0);
  const baseMs = date.getTime();
  if (
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() !== month - 1 ||
    date.getUTCDate() !== day ||
    date.getUTCHours() !== hour ||
    date.getUTCMinutes() !== minute ||
    date.getUTCSeconds() !== second
  ) {
    return null;
  }

  const epochMs = baseMs + millis - offsetMinutes * 60_000;
  const wholeSecondMs = Math.floor(epochMs / 1000) * 1000;
  const utcDate = new Date(wholeSecondMs).toISOString().slice(0, 19) + "Z";
  return { epochMs, utcDate };
}
