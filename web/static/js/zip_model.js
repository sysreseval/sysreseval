// A zip read in the browser without inflating anything: the PDF reports of the Archives page
// asked with their manifest come in a zip whose members are stored (`sre report outline
// --manifest`), so a member is a slice of the bytes received.  The reader refuses what it does
// not handle (a compressed or encrypted member, zip64, several disks, a name written twice)
// instead of guessing.  Pure functions on a Uint8Array: no DOM, tested without a page.

const END_SIGNATURE = 0x06054b50;        // the end of the central directory
const CENTRAL_SIGNATURE = 0x02014b50;    // an entry of the central directory
const LOCAL_SIGNATURE = 0x04034b50;      // the header before the bytes of a member
const END_SIZE = 22;
const CENTRAL_SIZE = 46;
const LOCAL_SIZE = 30;
const MAX_COMMENT = 0xffff;
const STORED = 0;
const FLAG_ENCRYPTED = 0x0001;
const FLAG_UTF8 = 0x0800;

export class ZipError extends Error {}

let crcTable = null;

// the CRC-32 of a Uint8Array (the one a zip keeps for each member)
export function crc32(bytes) {
  if (!crcTable) {
    crcTable = new Uint32Array(256);
    for (let n = 0; n < 256; n += 1) {
      let c = n;
      for (let k = 0; k < 8; k += 1) {
        c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      }
      crcTable[n] = c >>> 0;
    }
  }
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i += 1) {
    crc = crcTable[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function endOffset(view) {
  const lowest = Math.max(0, view.byteLength - END_SIZE - MAX_COMMENT);
  for (let at = view.byteLength - END_SIZE; at >= lowest; at -= 1) {
    if (view.getUint32(at, true) === END_SIGNATURE && at + END_SIZE + view.getUint16(at + 20, true) === view.byteLength) {
      return at;
    }
  }
  throw new ZipError('not a zip file');
}

function memberName(bytes, flags) {
  if (!(flags & FLAG_UTF8) && bytes.some((b) => b > 0x7f)) {
    throw new ZipError('a member name is not UTF-8');
  }
  try {
    return new TextDecoder('utf-8', {fatal: true}).decode(bytes);
  } catch (e) {
    throw new ZipError('a member name is not UTF-8');
  }
}

// the members of the stored zip `bytes` (a Uint8Array): [{name, start, size, crc}] in the order
// of the central directory, `start` being the offset of the bytes of the member
export function readStoredZip(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength < END_SIZE) {
    throw new ZipError('not a zip file');
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const end = endOffset(view);
  const count = view.getUint16(end + 10, true);
  const directorySize = view.getUint32(end + 12, true);
  const directoryStart = view.getUint32(end + 16, true);
  if (view.getUint16(end + 4, true) || view.getUint16(end + 6, true) || view.getUint16(end + 8, true) !== count) {
    throw new ZipError('a zip in several parts is not handled');
  }
  if (count === 0xffff || directorySize === 0xffffffff || directoryStart === 0xffffffff) {
    throw new ZipError('a zip64 file is not handled');
  }
  if (directoryStart + directorySize > end) {
    throw new ZipError('damaged zip file');
  }
  const members = [];
  const names = new Set();
  let at = directoryStart;
  for (let i = 0; i < count; i += 1) {
    if (at + CENTRAL_SIZE > end || view.getUint32(at, true) !== CENTRAL_SIGNATURE) {
      throw new ZipError('damaged zip file');
    }
    const flags = view.getUint16(at + 8, true);
    const method = view.getUint16(at + 10, true);
    const crc = view.getUint32(at + 16, true);
    const packed = view.getUint32(at + 20, true);
    const size = view.getUint32(at + 24, true);
    const nameLength = view.getUint16(at + 28, true);
    const extraLength = view.getUint16(at + 30, true);
    const commentLength = view.getUint16(at + 32, true);
    const local = view.getUint32(at + 42, true);
    if (at + CENTRAL_SIZE + nameLength + extraLength + commentLength > end) {
      throw new ZipError('damaged zip file');
    }
    const name = memberName(bytes.subarray(at + CENTRAL_SIZE, at + CENTRAL_SIZE + nameLength), flags);
    if (flags & FLAG_ENCRYPTED) {
      throw new ZipError(`the member ${name} is encrypted`);
    }
    if (method !== STORED || packed !== size) {
      throw new ZipError(`the member ${name} is compressed`);
    }
    if (size === 0xffffffff || local === 0xffffffff) {
      throw new ZipError('a zip64 file is not handled');
    }
    if (names.has(name)) {
      throw new ZipError(`the member ${name} is there twice`);
    }
    if (local + LOCAL_SIZE > directoryStart || view.getUint32(local, true) !== LOCAL_SIGNATURE) {
      throw new ZipError('damaged zip file');
    }
    const start = local + LOCAL_SIZE + view.getUint16(local + 26, true) + view.getUint16(local + 28, true);
    if (start + size > directoryStart) {
      throw new ZipError('damaged zip file');
    }
    names.add(name);
    members.push({name, start, size, crc});
    at += CENTRAL_SIZE + nameLength + extraLength + commentLength;
  }
  return members;
}

// the bytes of a member (a view on `bytes`, nothing copied), checked against its CRC-32
export function memberBytes(bytes, member) {
  const data = bytes.subarray(member.start, member.start + member.size);
  if (crc32(data) !== member.crc) {
    throw new ZipError(`the member ${member.name} is damaged`);
  }
  return data;
}

// the member named `name`, or a ZipError
export function findMember(members, name) {
  const member = members.find((m) => m.name === name);
  if (!member) {
    throw new ZipError(`no member ${name}`);
  }
  return member;
}
