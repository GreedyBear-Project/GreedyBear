export function isObject(obj) {
  return typeof obj === "object" && obj !== null;
}

export function isEmptyObject(obj) {
  return !Object.keys(obj).length;
}

export function isFunction(func) {
  return typeof func === "function";
}

export function getObjectSubset(obj, keys) {
  return Object.fromEntries(
    Object.entries(obj).filter(([key]) => keys.includes(key)),
  );
}

function randomHSL() {
  return `hsla(${~~(360 * Math.random())},70%,70%,0.8)`;
}

function getRandomColor() {
  return `#${(0x1000000 + Math.random() * 0xffffff).toString(16).substr(1, 6)}`;
}

export function getRandomColorsArray(len = 10, hsl = false) {
  return Array.from({ length: len }, hsl ? randomHSL : getRandomColor);
}

export function readFileAsync(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      resolve(reader.result);
    };
    reader.onerror = reject;
    reader.readAsBinaryString(file);
  });
}

export function objToString(obj) {
  const stringify = (key, val) =>
    typeof val === "object"
      ? Object.entries(val).map(([k, v]) =>
          stringify(Number.isNaN(k) ? `${key}.${k}` : `${key}[${k}]`, v),
        )
      : `${key}: ${val}`;
  return Object.entries(obj).reduce(
    (str, [key, val]) => `${str}${stringify(key, val)}\n`,
    "",
  );
}

export function uniq(arr) {
  return arr.filter((x, i, a) => a.indexOf(x) === i);
}

export function diff(arr1, arr2, accesorFn = (d) => d) {
  return arr1.filter((x) => arr2.indexOf(accesorFn(x)) < 0);
}

// Backend runs with USE_TZ=False and TIME_ZONE="UTC", so ISO datetimes arrive
// without a trailing "Z" or offset. Append "Z" when a time component has no
// timezone so JS parses it as UTC instead of the browser's local timezone.
export function normalizeUtcTimestamp(value) {
  const str = String(value).trim();
  const hasTime = /[T ]\d{2}:\d{2}/.test(str);
  const hasTimezone = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(str);
  return hasTime && !hasTimezone ? `${str.replace(" ", "T")}Z` : str;
}
