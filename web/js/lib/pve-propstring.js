/**
 * Lossless Proxmox VE property-string codec matching src/pve/propstring.rs.
 *
 * Handles:
 * - Leading positional default-key values: `local-nvme:vm-100-disk-0,discard=on,size=64G`
 * - Key/value entries: `virtio=BC:24:11:AA:BB:CC,bridge=vmbr0,tag=10`
 * - Bare flags: `ro`
 * - Quoted commas & backslash-escaped commas: `comment="rack A, slot 3",extra=a\,b`
 * - Preserves entry order and unknown keys across parse -> edit -> serialize round-trips.
 */

function splitPropSegments(input) {
  const segments = [];
  let current = "";
  let inQuotes = false;
  let escaped = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\") {
      current += ch;
      escaped = true;
    } else if (ch === '"') {
      inQuotes = !inQuotes;
      current += ch;
    } else if (ch === "," && !inQuotes) {
      segments.push(current);
      current = "";
    } else {
      current += ch;
    }
  }
  if (current.length > 0) {
    segments.push(current);
  }
  return segments;
}

function splitKeyValue(segment) {
  const eqIdx = segment.indexOf("=");
  if (eqIdx <= 0) {
    return null;
  }
  const key = segment.slice(0, eqIdx);
  if (key.includes('"') || key.includes(" ")) {
    return null;
  }
  return [key, segment.slice(eqIdx + 1)];
}

function unquoteValue(raw) {
  if (raw.length >= 2 && raw.startsWith('"') && raw.endsWith('"')) {
    const inner = raw.slice(1, -1);
    let out = "";
    for (let i = 0; i < inner.length; i++) {
      if (inner[i] === "\\" && i + 1 < inner.length) {
        out += inner[i + 1];
        i++;
      } else {
        out += inner[i];
      }
    }
    return { value: out, quoted: true };
  }
  return { value: raw, quoted: false };
}

function valueNeedsQuotes(value) {
  if (/[\x00-\x1f\x7f]/.test(value)) {
    return true;
  }
  let escaped = false;
  for (let i = 0; i < value.length; i++) {
    const ch = value[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      continue;
    }
    if (ch === "," || ch === '"') {
      return true;
    }
  }
  return escaped;
}

export class PropString {
  constructor(entries = []) {
    this._entries = entries.map((e) => ({ ...e }));
  }

  static parse(raw) {
    if (typeof raw !== "string") {
      return new PropString([]);
    }
    const trimmed = raw.trim();
    if (!trimmed) {
      return new PropString([]);
    }
    const segments = splitPropSegments(trimmed);
    const entries = [];
    for (const seg of segments) {
      if (!seg) {
        continue;
      }
      const kv = splitKeyValue(seg);
      if (kv) {
        const [key, rawVal] = kv;
        const { value, quoted } = unquoteValue(rawVal);
        entries.push({ kind: "kv", key, value, quoted });
      } else {
        entries.push({ kind: "bare", value: seg });
      }
    }
    return new PropString(entries);
  }

  isEmpty() {
    return this._entries.length === 0;
  }

  entries() {
    return this._entries.map((e) => ({ ...e }));
  }

  leading() {
    if (this._entries.length > 0 && this._entries[0].kind === "bare") {
      return this._entries[0].value;
    }
    return undefined;
  }

  setLeading(value) {
    const str = String(value);
    if (this._entries.length > 0 && this._entries[0].kind === "bare") {
      this._entries[0].value = str;
    } else {
      this._entries.unshift({ kind: "bare", value: str });
    }
    return this;
  }

  clearLeading() {
    if (this._entries.length > 0 && this._entries[0].kind === "bare") {
      return this._entries.shift().value;
    }
    return undefined;
  }

  get(key) {
    const found = this._entries.find((e) => e.kind === "kv" && e.key === key);
    return found ? found.value : undefined;
  }

  getWithDefaultKey(key, defaultKey) {
    const direct = this.get(key);
    if (direct !== undefined) {
      return direct;
    }
    if (key === defaultKey) {
      return this.leading();
    }
    return undefined;
  }

  containsKey(key) {
    return this.get(key) !== undefined;
  }

  set(key, value) {
    const strVal = String(value);
    const needsQuotes = valueNeedsQuotes(strVal);
    for (const entry of this._entries) {
      if (entry.kind === "kv" && entry.key === key) {
        entry.value = strVal;
        entry.quoted = entry.quoted || needsQuotes;
        return this;
      }
    }
    this._entries.push({ kind: "kv", key, value: strVal, quoted: needsQuotes });
    return this;
  }

  setWithDefaultKey(key, value, defaultKey) {
    if (key === defaultKey && !this.containsKey(key)) {
      return this.setLeading(value);
    }
    return this.set(key, value);
  }

  remove(key) {
    const idx = this._entries.findIndex((e) => e.kind === "kv" && e.key === key);
    if (idx === -1) {
      return undefined;
    }
    return this._entries.splice(idx, 1)[0].value;
  }

  toObject(defaultKey = null) {
    const obj = Object.create(null);
    for (let i = 0; i < this._entries.length; i++) {
      const entry = this._entries[i];
      if (entry.kind === "kv") {
        obj[entry.key] = entry.value;
      } else if (i === 0 && defaultKey && obj[defaultKey] === undefined) {
        obj[defaultKey] = entry.value;
      }
    }
    return obj;
  }

  toString() {
    return this._entries
      .map((entry) => {
        if (entry.kind === "bare") {
          return entry.value;
        }
        if (entry.quoted || valueNeedsQuotes(entry.value)) {
          const escaped = entry.value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
          return `${entry.key}="${escaped}"`;
        }
        return `${entry.key}=${entry.value}`;
      })
      .join(",");
  }
}

export function parsePropString(raw) {
  return PropString.parse(raw);
}

export function serializePropString(ps) {
  return ps instanceof PropString ? ps.toString() : String(ps ?? "");
}
