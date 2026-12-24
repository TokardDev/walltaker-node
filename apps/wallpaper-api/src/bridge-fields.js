export const match = (pattern) => (value) => typeof value === 'string' && pattern.test(value);
export const isPeer = match(/^[a-z][a-z0-9-]{0,31}$/);
export const isRandomId = match(/^[A-Za-z0-9_-]{22}$/);
export const whole =
  (min, max = Number.MAX_SAFE_INTEGER) =>
  (value) =>
    Number.isSafeInteger(value) && value >= min && value <= max;
export const isPlain = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
export const isBatch = (records) =>
  Array.isArray(records) &&
  records.length <= 200 &&
  records.every(
    (record, i) => isPlain(record) && whole(1)(record.seq) && (i === 0 || record.seq === records[i - 1].seq + 1),
  );
