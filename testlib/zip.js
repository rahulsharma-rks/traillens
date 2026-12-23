// Minimal zip writer for tests: entries is { name: string | Buffer }.
const zlib = require("zlib");
module.exports = function zip(entries, { store = false } = {}) {
  const local = [],
    dir = [];
  let at = 0;
  for (const [name, data] of Object.entries(entries)) {
    const n = Buffer.from(name),
      raw = Buffer.from(data),
      body = store ? raw : zlib.deflateRawSync(raw),
      m = store ? 0 : 8;
    const l = Buffer.alloc(30);
    l.writeUInt32LE(0x04034b50, 0);
    l.writeUInt16LE(20, 4);
    l.writeUInt16LE(m, 8);
    l.writeUInt32LE(body.length, 18);
    l.writeUInt32LE(raw.length, 22);
    l.writeUInt16LE(n.length, 26);
    const d = Buffer.alloc(46);
    d.writeUInt32LE(0x02014b50, 0);
    d.writeUInt16LE(m, 10);
    d.writeUInt32LE(body.length, 20);
    d.writeUInt32LE(raw.length, 24);
    d.writeUInt16LE(n.length, 28);
    d.writeUInt32LE(at, 42);
    local.push(l, n, body);
    dir.push(d, n);
    at += 30 + n.length + body.length;
  }
  const cd = Buffer.concat(dir),
    e = Buffer.alloc(22);
  e.writeUInt32LE(0x06054b50, 0);
  e.writeUInt16LE(Object.keys(entries).length, 8);
  e.writeUInt16LE(Object.keys(entries).length, 10);
  e.writeUInt32LE(cd.length, 12);
  e.writeUInt32LE(at, 16);
  return Buffer.concat([...local, cd, e]);
};
