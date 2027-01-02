// How long it takes to read rows of a table that stays in the browser's storage, for a model whose table is larger than the
// engine's memory allows (Bolt's: 262,144 rows of 10,764 bytes). Made-up bytes, no engine, and the file goes away at the end.
"use strict";

const rowCount = 262144, rowBytes = 10764;
const name = "rows.made-up";
let handle;
const folder = async () => (await navigator.storage.getDirectory()).getDirectoryHandle("rows", {create: true});

// the same places each time: a run and a second one ask for the same rows
let state = 7;
const random = (below) => { state ^= state << 13; state ^= state >>> 17; state ^= state << 5; return Math.floor((state >>> 0) / 4294967296 * below); };
const pause = (milliseconds) => new Promise((resolve) => setTimeout(resolve, milliseconds));
const sorted = (times) => times.slice().sort((a, b) => a - b);
const pieceOf = () => { const places = new Set(); while (places.size < 1024) places.add(random(rowCount)); return Array.from(places); };
const summed = (times) => { const all = sorted(times); return {count: all.length, mean: all.reduce((sum, one) => sum + one, 0) / all.length,
  median: all[Math.floor(all.length / 2)], p99: all[Math.floor(all.length * 0.99)], most: all.at(-1)}; };

const operations = {
  async write() {
    handle = await (await (await folder()).getFileHandle(name, {create: true})).createSyncAccessHandle();
    const block = new Uint8Array(1024 * rowBytes), words = new Uint32Array(block.buffer);
    let x = 1;
    const start = performance.now();
    for (let row = 0; row < rowCount; row += 1024) {
      for (let n = 0; n < words.length; n++) { x ^= x << 13; x ^= x >>> 17; x ^= x << 5; words[n] = x; }
      // the number of the row stands at its start, so that a wrong place would show
      for (let n = 0; n < 1024; n++) words[n * rowBytes / 4] = row + n;
      handle.write(block, {at: row * rowBytes});
    }
    handle.flush();
    const byteCount = handle.getSize();
    handle.close();
    return {milliseconds: performance.now() - start, byteCount};
  },
  // a handle that others may hold as well, where the browser has the mode; the only one otherwise
  async open() {
    handle = await (await (await folder()).getFileHandle(name)).createSyncAccessHandle({mode: "read-only"});
    return {mode: handle.mode ?? "readwrite: no other worker may read"};
  },
  // these rows and no others: one worker's part of a piece
  async rows({places}) {
    const rows = new Uint8Array(places.length * rowBytes);
    for (let k = 0; k < places.length; k++) if (handle.read(rows.subarray(k * rowBytes, (k + 1) * rowBytes), {at: places[k] * rowBytes}) !== rowBytes) throw new Error("a row came short");
    return rows.buffer;
  },
  // 1,024 rows at once from one worker without a handle: the browser reads them side by side, and the worker waits
  async blobs({count}) {
    const file = await (await (await folder()).getFileHandle(name)).getFile(), times = [];
    for (let n = 0; n < count; n++) {
      const places = pieceOf();
      const start = performance.now();
      const rows = await Promise.all(places.map(async (place) => new Uint32Array(await file.slice(place * rowBytes, (place + 1) * rowBytes).arrayBuffer())));
      times.push(performance.now() - start);
      if (rows.some((row, k) => row.length * 4 !== rowBytes || row[0] !== places[k])) throw new Error("a wrong row");
    }
    return summed(times);
  },
  // one row at a time; with a wait before each, as between two written words
  async single({count, wait = 0}) {
    const row = new Uint8Array(rowBytes), number = new Uint32Array(row.buffer, 0, 1), times = [];
    for (let n = 0; n < count; n++) {
      if (wait !== 0) await pause(wait);
      const at = random(rowCount);
      const start = performance.now();
      const read = handle.read(row, {at: at * rowBytes});
      times.push(performance.now() - start);
      if (read !== rowBytes || number[0] !== at) throw new Error(`row ${at}: ${read} bytes, number ${number[0]}`);
    }
    return summed(times);
  },
  // 1,024 different rows at once, as for one piece of a long text; in the order of the file or as they come
  async piece({count, ordered}) {
    const rows = new Uint8Array(1024 * rowBytes), times = [];
    for (let n = 0; n < count; n++) {
      const places = pieceOf();
      const start = performance.now();
      const wanted = ordered ? places.sort((a, b) => a - b) : places;
      for (let k = 0; k < 1024; k++) if (handle.read(rows.subarray(k * rowBytes, (k + 1) * rowBytes), {at: wanted[k] * rowBytes}) !== rowBytes) throw new Error("a row came short");
      times.push(performance.now() - start);
    }
    return summed(times);
  },
  // the rows of these words in a layout of `tables` tables one after the other, each with `width` bytes a word: in the order of
  // the file, and rows with no more than `gap` bytes between them in one read. One worker's part has the tables from `first` on.
  async layout({places, first, tables, width, gap}) {
    const wanted = places.slice().sort((a, b) => a - b), bytes = new Uint8Array(1 << 20);
    let reads = 0, read = 0;
    const start = performance.now();
    for (let table = first; table < first + tables; table++) {
      for (let k = 0; k < wanted.length;) {
        let end = k + 1;
        while (end < wanted.length && (wanted[end] - wanted[end - 1] - 1) * width <= gap && (wanted[end] - wanted[k] + 1) * width <= bytes.length) end++;
        const size = (wanted[end - 1] - wanted[k] + 1) * width;
        if (handle.read(bytes.subarray(0, size), {at: (table * rowCount + wanted[k]) * width}) !== size) throw new Error("a row came short");
        reads++;
        read += size;
        k = end;
      }
    }
    return {milliseconds: performance.now() - start, reads, read};
  },
  // reads the whole file, which puts it into the system's cache
  async warm() {
    const block = new Uint8Array(1024 * rowBytes);
    for (let row = 0; row < rowCount; row += 1024) handle.read(block, {at: row * rowBytes});
    return {};
  },
  async leave() {
    handle?.close();
    handle = undefined;
    return {};
  },
  async remove() {
    handle?.close();
    await (await navigator.storage.getDirectory()).removeEntry("rows", {recursive: true});
    return navigator.storage.estimate();
  },
};

onmessage = async ({data: {op, args}}) => {
  try { const result = await operations[op](args ?? {}); postMessage({result}, result instanceof ArrayBuffer ? [result] : []); } catch (error) { postMessage({error: String(error)}); }
};
