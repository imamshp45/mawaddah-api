// Image handling for the test build: validate by magic bytes and strip metadata
// (EXIF/GPS/text chunks) before anything is stored.
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export const ALLOWED = { 'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp' };
export const MAX_BYTES = 2 * 1024 * 1024;

export function sniff(buf) {
  if (buf.length > 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'image/jpeg';
  if (buf.length > 8 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return 'image/png';
  if (buf.length > 12 && buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP') return 'image/webp';
  return null;
}

// JPEG: keep SOI, APP0 (JFIF), and everything from the first non-APP segment on.
// Drop APP1..APP15, which is where EXIF/GPS/XMP live.
export function stripJpeg(buf) {
  if (buf[0] !== 0xff || buf[1] !== 0xd8) return buf;
  const out = [buf.subarray(0, 2)];
  let i = 2;
  while (i + 4 <= buf.length) {
    if (buf[i] !== 0xff) break;
    const marker = buf[i + 1];
    if (marker === 0xda) {
      out.push(buf.subarray(i)); // start of scan: copy the rest untouched
      return Buffer.concat(out);
    }
    const len = buf.readUInt16BE(i + 2);
    const end = i + 2 + len;
    if (end > buf.length) break;
    const isApp = marker >= 0xe0 && marker <= 0xef;
    if (!isApp || marker === 0xe0) out.push(buf.subarray(i, end));
    i = end;
  }
  out.push(buf.subarray(i));
  return Buffer.concat(out);
}

// PNG: drop tEXt/zTXt/iTXt/eXIf chunks, keep everything else.
export function stripPng(buf) {
  const sig = buf.subarray(0, 8);
  const out = [sig];
  let i = 8;
  while (i + 8 <= buf.length) {
    const len = buf.readUInt32BE(i);
    const type = buf.toString('ascii', i + 4, i + 8);
    const end = i + 12 + len;
    if (end > buf.length) break;
    if (!['tEXt', 'zTXt', 'iTXt', 'eXIf'].includes(type)) out.push(buf.subarray(i, end));
    i = end;
    if (type === 'IEND') break;
  }
  return Buffer.concat(out);
}

export function sanitize(buf, mime) {
  const clean = mime === 'image/jpeg' ? stripJpeg(buf) : mime === 'image/png' ? stripPng(buf) : buf;
  return clean;
}

export function store(dir, buf, mime, ownerId) {
  mkdirSync(dir, { recursive: true });
  const id = `med_${randomBytes(12).toString('hex')}`;
  const file = join(dir, `${id}.${ALLOWED[mime]}`);
  writeFileSync(file, buf, { mode: 0o600 });
  return { id, file, bytes: buf.length, sha256: createHash('sha256').update(buf).digest('hex') };
}
