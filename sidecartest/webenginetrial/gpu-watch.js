// Counts what an engine asks of WebGPU, for the trial alone and only when it is asked to: the memory that is alive by the size
// of its pieces, the bytes that the processor writes, the hand-overs, the waits, and the group shapes of its programs. Counts
// are the same on a busy computer, times aren't.

const bytesOfFormat = {rgba16float: 8, rgba32float: 16, r32float: 4, r32uint: 4, rgba8unorm: 4, rgba8uint: 4, rgba32uint: 16, rgba16uint: 8, r8unorm: 1, rg32uint: 8};

let live;          // GPUBuffer or GPUTexture -> its size; what is collected without destroy() leaves by the registry
let alive;         // size and kind -> how many are alive
let counts, writes, shapes;
let written = 0;       // bytes that the processor wrote and that no hand-over has taken yet
let inFlight = 0;      // bytes handed over with work that the chip has not said to have finished
const fresh = () => { counts = {submits: 0, commandBuffers: 0, writes: 0, writtenBytes: 0, maps: 0, waits: 0, created: 0, createdBytes: 0, destroyed: 0, collected: 0, mostBytesInFlight: inFlight, mostSubmitsInFlight: 0}; writes = new Map(); };
const add = (map, key, n) => { const now = (map.get(key) ?? 0) + n; if (now === 0) map.delete(key); else map.set(key, now); };

const usages = {MAP_READ: 1, MAP_WRITE: 2, COPY_SRC: 4, COPY_DST: 8, INDEX: 16, VERTEX: 32, UNIFORM: 64, STORAGE: 128, INDIRECT: 256, QUERY_RESOLVE: 512};
const named = (usage) => Object.entries(usages).filter(([, bit]) => usage & bit).map(([name]) => name).join("+");

export function watch() {
  if (live !== undefined) return;
  live = new Map(); alive = new Map(); shapes = new Map();
  fresh();
  const names = new WeakMap();
  const collected = new FinalizationRegistry((key) => { if (live.delete(key.id)) { add(alive, key.text, -1); counts.collected++; } });
  let id = 0;
  const born = (thing, text, bytes) => {
    const key = {id: ++id, text};
    live.set(key.id, bytes); names.set(thing, key); collected.register(thing, key);
    add(alive, text, 1); counts.created++; counts.createdBytes += bytes;
  };
  const gone = (thing) => { const key = names.get(thing); if (key !== undefined && live.delete(key.id)) { add(alive, key.text, -1); counts.destroyed++; } };
  const wrap = (kind, name, make) => { const before = kind.prototype[name]; kind.prototype[name] = make(before); };

  wrap(GPUDevice, "createBuffer", (before) => function (descriptor) {
    const buffer = before.call(this, descriptor);
    born(buffer, `buffer ${descriptor.size} ${named(descriptor.usage)}${descriptor.mappedAtCreation ? " mapped" : ""}`, descriptor.size);
    return buffer;
  });
  wrap(GPUDevice, "createTexture", (before) => function (descriptor) {
    const texture = before.call(this, descriptor);
    const bytes = texture.width * texture.height * texture.depthOrArrayLayers * (bytesOfFormat[texture.format] ?? 0);
    born(texture, `texture ${bytes} ${texture.format} ${texture.width}x${texture.height}x${texture.depthOrArrayLayers}`, bytes);
    return texture;
  });
  wrap(GPUBuffer, "destroy", (before) => function () { gone(this); return before.call(this); });
  wrap(GPUTexture, "destroy", (before) => function () { gone(this); return before.call(this); });
  wrap(GPUBuffer, "mapAsync", (before) => function (...all) { counts.maps++; return before.apply(this, all); });
  // The answer to `done` arrives when this Worker next lets its events in, as the engine's own would. So these bytes are the most
  // that the engine left behind without asking, not what the chip still had to do.
  const done = GPUQueue.prototype.onSubmittedWorkDone;
  let submitsInFlight = 0;
  wrap(GPUQueue, "submit", (before) => function (buffers) {
    counts.submits++; counts.commandBuffers += buffers.length;
    const result = before.call(this, buffers);
    const bytes = written;
    written = 0; inFlight += bytes; submitsInFlight++;
    counts.mostBytesInFlight = Math.max(counts.mostBytesInFlight, inFlight);
    counts.mostSubmitsInFlight = Math.max(counts.mostSubmitsInFlight, submitsInFlight);
    const finished = () => { inFlight -= bytes; submitsInFlight--; };
    done.call(this).then(finished, finished);
    return result;
  });
  wrap(GPUQueue, "onSubmittedWorkDone", (before) => function () { counts.waits++; return before.call(this); });
  wrap(GPUQueue, "writeBuffer", (before) => function (buffer, offset, data, from = 0, size) {
    const unit = ArrayBuffer.isView(data) ? data.BYTES_PER_ELEMENT ?? 1 : 1;
    const bytes = size === undefined ? data.byteLength - from * unit : size * unit;
    counts.writes++; counts.writtenBytes += bytes; written += bytes; add(writes, bytes, 1);
    return before.apply(this, arguments);
  });
  wrap(GPUQueue, "writeTexture", (before) => function (to, data, layout, size) {
    const bytes = data.byteLength - (layout.offset ?? 0);
    counts.writes++; counts.writtenBytes += bytes; written += bytes; add(writes, bytes, 1);
    return before.call(this, to, data, layout, size);
  });
  wrap(GPUDevice, "createShaderModule", (before) => function (descriptor) {
    const shape = descriptor.code.match(/@workgroup_size\(([^)]*)\)/)?.[1].replace(/\s/g, "") ?? "none";
    add(shapes, shape, 1);
    return before.call(this, descriptor);
  });
}

// what was counted since the last call, and what is alive now, the largest shares first
export function watched() {
  if (live === undefined) return undefined;
  const sizeOf = (text) => Number(text.split(" ")[1]);
  const share = ([text, count]) => sizeOf(text) * count;
  const result = {...counts, aliveBytes: [...live.values()].reduce((sum, one) => sum + one, 0), alivePieces: live.size,
    alive: [...alive].sort((a, b) => share(b) - share(a)).slice(0, 25).map(([text, count]) => ({text, count})),
    largestWrites: [...writes].sort(([a, n], [b, m]) => b * m - a * n).slice(0, 10).map(([bytes, count]) => ({bytes, count})),
    shapes: Object.fromEntries(shapes)};
  fresh();
  return result;
}
