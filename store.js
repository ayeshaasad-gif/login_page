'use strict';
const fs = require('node:fs');
const path = require('node:path');

// Tiny JSON-file user store. Writes are atomic (temp file + rename).
class UserStore {
  constructor(file) {
    this.file = file;
    this.users = new Map();
    this._load();
  }

  _load() {
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    if (!fs.existsSync(this.file)) {
      fs.writeFileSync(this.file, '{}');
      return;
    }
    const raw = fs.readFileSync(this.file, 'utf8').trim() || '{}';
    let data;
    try {
      data = JSON.parse(raw);
    } catch {
      throw new Error(`User database is corrupted: ${this.file}`);
    }
    for (const [k, v] of Object.entries(data)) this.users.set(k, v);
  }

  _persist() {
    const tmp = `${this.file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(Object.fromEntries(this.users), null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }

  get(key) {
    return this.users.get(key) || null;
  }

  // Returns false if the key already exists.
  create(key, user) {
    if (this.users.has(key)) return false;
    this.users.set(key, user);
    try {
      this._persist();
    } catch (err) {
      this.users.delete(key);
      throw err;
    }
    return true;
  }
}

module.exports = { UserStore };
