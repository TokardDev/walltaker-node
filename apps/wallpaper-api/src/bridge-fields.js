const TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/;
const NOT_IN_LINE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
export const match = (pattern) => (value) => typeof value === 'string' && pattern.test(value);
export const isPeer = match(/^[a-z][a-z0-9-]{0,31}$/);
export const isId = match(/^[A-Za-z0-9_-]{1,64}$/);
export const isRandomId = match(/^[A-Za-z0-9_-]{22}$/);
// JS accepts February 30 and year 0, PostgreSQL doesn't.
export const isTime = (value) =>
  match(TIME)(value) &&
  value >= '0001' &&
  !Number.isNaN(Date.parse(value)) &&
  new Date(value).toISOString().slice(0, 19) === value.slice(0, 19);
export const text = (max) => (value) =>
  typeof value === 'string' &&
  value.isWellFormed() &&
  value !== '' &&
  !NOT_IN_LINE.test(value) &&
  [...value].length <= max;
export const whole =
  (min, max = Number.MAX_SAFE_INTEGER) =>
  (value) =>
    Number.isSafeInteger(value) && value >= min && value <= max;
export const oneOf =
  (...values) =>
  (value) =>
    values.includes(value);
export const nullable = (test) => (value) => value === null || test(value);
export const isPlain = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
export const isBatch = (records) =>
  Array.isArray(records) &&
  records.length <= 200 &&
  records.every(
    (record, i) => isPlain(record) && whole(1)(record.seq) && (i === 0 || record.seq === records[i - 1].seq + 1),
  );

export const check = (ok, field) => {
  if (!ok) throw Object.assign(new Error(`Invalid ${field}`), { field });
};
export const pick = (value, fields, name = 'body') => {
  check(isPlain(value), name);
  return Object.fromEntries(
    Object.entries(fields).map(([key, test]) => {
      check(test(value[key]), key);
      return [key, value[key]];
    }),
  );
};
