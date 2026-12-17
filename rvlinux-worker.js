"use strict";

const EBADF = 8, EEXIST = 20, EINVAL = 28, ENOENT = 44, ENOTDIR = 54;
const O_CREAT = 1, O_DIRECTORY = 2, O_EXCL = 4, O_TRUNC = 8;
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const outDecoders = [null, new TextDecoder(), new TextDecoder()];

let memory = null;
let outBuf = "";
let wasmPromise = null;

class ProcExit extends Error {
  constructor(code) {
    super("exit " + code);
    this.code = code;
  }
}

function flush() {
  if (outBuf) {
    postMessage({ type: "output", text: outBuf });
    outBuf = "";
  }
}

function writeOut(fd, bytes) {
  outBuf += outDecoders[fd].decode(bytes, { stream: true });
  if (outBuf.includes("\n") || outBuf.length >= 512) flush();
}

function view() {
  return new DataView(memory.buffer);
}

function makeWasi(args, elfBytes, extraFiles, stdinText) {
  const argBytes = args.map((s) => encoder.encode(s + "\0"));
  const stdinBytes = encoder.encode(stdinText || "");
  let stdinPos = 0;

  const files = new Map();
  let nextIno = 10n;
  function putFile(name, u8) {
    files.set(name, { data: u8, size: u8.length, ino: nextIno++, isDir: false });
  }
  putFile("prog.elf", new Uint8Array(elfBytes));
  for (const ef of (extraFiles || [])) {
    putFile(ef.name, new Uint8Array(ef.bytes));
  }

  const fds = new Map();
  let nextFd = 4;

  function cleanPath(ptr, len) {
    const raw = decoder.decode(new Uint8Array(memory.buffer, ptr, len));
    return raw.replace(/^\.\//, "").replace(/^\/+/, "");
  }

  function writeFilestat(ptr, ino, filetype, size) {
    const v = view();
    new Uint8Array(memory.buffer, ptr, 64).fill(0);
    v.setBigUint64(ptr + 0, 1n, true);      /* dev */
    v.setBigUint64(ptr + 8, ino, true);     /* ino */
    v.setUint8(ptr + 16, filetype);         /* filetype: 2=char, 3=dir, 4=reg */
    v.setBigUint64(ptr + 24, 1n, true);     /* nlink */
    v.setBigUint64(ptr + 32, BigInt(size), true); /* size */
    const now = BigInt(Date.now()) * 1000000n;
    v.setBigUint64(ptr + 40, now, true);    /* atim */
    v.setBigUint64(ptr + 48, now, true);    /* mtim */
    v.setBigUint64(ptr + 56, now, true);    /* ctim */
  }

  return {
    args_sizes_get(argcPtr, argvBufSizePtr) {
      const v = view();
      let total = 0;
      for (const b of argBytes) total += b.length;
      v.setUint32(argcPtr, argBytes.length, true);
      v.setUint32(argvBufSizePtr, total, true);
      return 0;
    },
    args_get(argvPtr, argvBufPtr) {
      const v = view();
      const mem = new Uint8Array(memory.buffer);
      let off = argvBufPtr;
      for (let i = 0; i < argBytes.length; i++) {
        v.setUint32(argvPtr + i * 4, off, true);
        mem.set(argBytes[i], off);
        off += argBytes[i].length;
      }
      return 0;
    },
    clock_time_get(clockId, _precision, timePtr) {
      const v = view();
      let ns;
      if (clockId === 0) {
        ns = BigInt(Date.now()) * 1000000n;
      } else {
        const ms = (typeof performance !== "undefined" && performance.now) ? performance.now() : Date.now();
        ns = BigInt(Math.round(ms * 1000000));
      }
      v.setBigUint64(timePtr, ns, true);
      return 0;
    },
    fd_prestat_get(fd, bufPtr) {
      if (fd !== 3) return EBADF;
      const v = view();
      v.setUint8(bufPtr, 0);
      v.setUint32(bufPtr + 4, 1, true);
      return 0;
    },
    fd_prestat_dir_name(fd, pathPtr, pathLen) {
      if (fd !== 3 || pathLen < 1) return EBADF;
      new Uint8Array(memory.buffer, pathPtr, 1)[0] = 46; /* '.' */
      return 0;
    },
    path_open(dirfd, _dirflags, pathPtr, pathLen, oflags, _rBase, _rInh, fdflags, openedFdPtr) {
      if (dirfd !== 3) return EBADF;
      const name = cleanPath(pathPtr, pathLen);
      if (name === "" || name === ".") {
        const fd = nextFd++;
        fds.set(fd, { isDir: true, pos: 0 });
        view().setUint32(openedFdPtr, fd, true);
        return 0;
      }
      if (oflags & O_DIRECTORY) return ENOTDIR;
      let entry = files.get(name);
      if (entry) {
        if ((oflags & O_CREAT) && (oflags & O_EXCL)) return EEXIST;
        if (oflags & O_TRUNC) {
          entry.data = new Uint8Array(0);
          entry.size = 0;
        }
      } else {
        if (!(oflags & O_CREAT)) return ENOENT;
        entry = { data: new Uint8Array(256), size: 0, ino: nextIno++, isDir: false };
        files.set(name, entry);
      }
      const fd = nextFd++;
      fds.set(fd, { entry, pos: 0, append: (fdflags & 1) !== 0, isDir: false });
      view().setUint32(openedFdPtr, fd, true);
      return 0;
    },
    path_filestat_get(dirfd, _flags, pathPtr, pathLen, statPtr) {
      if (dirfd !== 3) return EBADF;
      const name = cleanPath(pathPtr, pathLen);
      if (name === "" || name === ".") {
        writeFilestat(statPtr, 1n, 3, 0);
        return 0;
      }
      const entry = files.get(name);
      if (!entry) return ENOENT;
      writeFilestat(statPtr, entry.ino, entry.isDir ? 3 : 4, entry.size);
      return 0;
    },
    path_filestat_set_times() {
      return 0;
    },
    path_create_directory(dirfd, pathPtr, pathLen) {
      if (dirfd !== 3) return EBADF;
      const name = cleanPath(pathPtr, pathLen);
      if (files.has(name)) return EEXIST;
      files.set(name, { data: new Uint8Array(0), size: 0, ino: nextIno++, isDir: true });
      return 0;
    },
    path_readlink() {
      return EINVAL;
    },
    path_unlink_file(dirfd, pathPtr, pathLen) {
      if (dirfd !== 3) return EBADF;
      const name = cleanPath(pathPtr, pathLen);
      if (!files.has(name)) return ENOENT;
      files.delete(name);
      return 0;
    },
    path_remove_directory(dirfd, pathPtr, pathLen) {
      if (dirfd !== 3) return EBADF;
      const name = cleanPath(pathPtr, pathLen);
      if (!files.has(name)) return ENOENT;
      files.delete(name);
      return 0;
    },
    path_rename(oldDirfd, oldPtr, oldLen, newDirfd, newPtr, newLen) {
      if (oldDirfd !== 3 || newDirfd !== 3) return EBADF;
      const oldName = cleanPath(oldPtr, oldLen);
      const newName = cleanPath(newPtr, newLen);
      const entry = files.get(oldName);
      if (!entry) return ENOENT;
      files.delete(oldName);
      files.set(newName, entry);
      return 0;
    },
    fd_fdstat_get(fd, statPtr) {
      const v = view();
      new Uint8Array(memory.buffer, statPtr, 24).fill(0);
      if (fd <= 2) v.setUint8(statPtr, 2);
      else if (fd === 3) v.setUint8(statPtr, 3);
      else if (fds.has(fd)) v.setUint8(statPtr, fds.get(fd).isDir ? 3 : 4);
      else return EBADF;
      v.setBigUint64(statPtr + 8, 0xffffffffffffffffn, true);
      v.setBigUint64(statPtr + 16, 0xffffffffffffffffn, true);
      return 0;
    },
    fd_fdstat_set_flags() {
      return 0;
    },
    fd_filestat_get(fd, statPtr) {
      if (fd <= 2) { writeFilestat(statPtr, BigInt(fd + 1), 2, 0); return 0; }
      if (fd === 3) { writeFilestat(statPtr, 1n, 3, 0); return 0; }
      const h = fds.get(fd);
      if (!h) return EBADF;
      if (h.isDir) { writeFilestat(statPtr, 1n, 3, 0); return 0; }
      writeFilestat(statPtr, h.entry.ino, 4, h.entry.size);
      return 0;
    },
    fd_filestat_set_size(fd, sizeBig) {
      const h = fds.get(fd);
      if (!h || h.isDir) return EBADF;
      const newSize = Number(sizeBig);
      if (newSize < 0) return EINVAL;
      if (newSize > h.entry.data.length) {
        const grown = new Uint8Array(newSize);
        grown.set(h.entry.data.subarray(0, h.entry.size));
        h.entry.data = grown;
      }
      h.entry.size = newSize;
      return 0;
    },
    fd_readdir(fd, bufPtr, bufLen, cookieBig, bufusedPtr) {
      if (fd !== 3 && !(fds.has(fd) && fds.get(fd).isDir)) return EBADF;
      const names = Array.from(files.keys());
      let cookie = Number(cookieBig);
      let used = 0;
      const v = view();
      const mem = new Uint8Array(memory.buffer);
      while (cookie < names.length) {
        const name = names[cookie];
        const entry = files.get(name);
        const nb = encoder.encode(name);
        if (used + 24 + nb.length > bufLen) break;
        v.setBigUint64(bufPtr + used + 0, BigInt(cookie + 1), true);
        v.setBigUint64(bufPtr + used + 8, entry.ino, true);
        v.setUint32(bufPtr + used + 16, nb.length, true);
        v.setUint8(bufPtr + used + 20, entry.isDir ? 3 : 4);
        mem.set(nb, bufPtr + used + 24);
        used += 24 + nb.length;
        cookie++;
      }
      v.setUint32(bufusedPtr, used, true);
      return 0;
    },
    fd_read(fd, iovs, count, nreadPtr) {
      const v = view();
      let total = 0;
      if (fd === 0) {
        for (let i = 0; i < count; i++) {
          const ptr = v.getUint32(iovs + i * 8, true);
          const len = v.getUint32(iovs + i * 8 + 4, true);
          const avail = Math.max(0, stdinBytes.length - stdinPos);
          const n = Math.min(len, avail);
          if (n > 0) {
            new Uint8Array(memory.buffer, ptr, n).set(stdinBytes.subarray(stdinPos, stdinPos + n));
            stdinPos += n;
            total += n;
          }
          if (n < len) break;
        }
        v.setUint32(nreadPtr, total, true);
        return 0;
      }
      const h = fds.get(fd);
      if (!h || h.isDir) return EBADF;
      for (let i = 0; i < count; i++) {
        const ptr = v.getUint32(iovs + i * 8, true);
        const len = v.getUint32(iovs + i * 8 + 4, true);
        const avail = Math.max(0, h.entry.size - h.pos);
        const n = Math.min(len, avail);
        if (n > 0) {
          new Uint8Array(memory.buffer, ptr, n).set(h.entry.data.subarray(h.pos, h.pos + n));
          h.pos += n;
          total += n;
        }
        if (n < len) break;
      }
      v.setUint32(nreadPtr, total, true);
      return 0;
    },
    fd_seek(fd, offsetBig, whence, newOffPtr) {
      const h = fds.get(fd);
      if (!h || h.isDir) return EBADF;
      const off = Number(offsetBig);
      let next;
      if (whence === 0) next = off;
      else if (whence === 1) next = h.pos + off;
      else if (whence === 2) next = h.entry.size + off;
      else return EINVAL;
      if (next < 0) return EINVAL;
      h.pos = next;
      view().setBigUint64(newOffPtr, BigInt(h.pos), true);
      return 0;
    },
    fd_write(fd, iovs, count, nwrittenPtr) {
      const v = view();
      let total = 0;
      if (fd === 1 || fd === 2) {
        for (let i = 0; i < count; i++) {
          const ptr = v.getUint32(iovs + i * 8, true);
          const len = v.getUint32(iovs + i * 8 + 4, true);
          writeOut(fd, new Uint8Array(memory.buffer, ptr, len));
          total += len;
        }
        v.setUint32(nwrittenPtr, total, true);
        return 0;
      }
      const h = fds.get(fd);
      if (!h || h.isDir) return EBADF;
      for (let i = 0; i < count; i++) {
        const ptr = v.getUint32(iovs + i * 8, true);
        const len = v.getUint32(iovs + i * 8 + 4, true);
        const bytes = new Uint8Array(memory.buffer, ptr, len);
        if (h.append) h.pos = h.entry.size;
        const end = h.pos + len;
        if (end > h.entry.data.length) {
          const grown = new Uint8Array(Math.max(end, h.entry.data.length * 2, 256));
          grown.set(h.entry.data.subarray(0, h.entry.size));
          h.entry.data = grown;
        }
        h.entry.data.set(bytes, h.pos);
        h.pos = end;
        if (end > h.entry.size) h.entry.size = end;
        total += len;
      }
      v.setUint32(nwrittenPtr, total, true);
      return 0;
    },
    fd_close(fd) {
      if (fds.has(fd)) {
        fds.delete(fd);
        return 0;
      }
      return (fd <= 3) ? 0 : EBADF;
    },
    poll_oneoff(_inPtr, outPtr, nsubscriptions, neventsPtr) {
      const v = view();
      for (let i = 0; i < nsubscriptions; i++) {
        new Uint8Array(memory.buffer, outPtr + i * 32, 32).fill(0);
      }
      v.setUint32(neventsPtr, nsubscriptions, true);
      return 0;
    },
    proc_exit(code) {
      throw new ProcExit(code);
    },
    _files: files
  };
}

async function getModule() {
  if (!wasmPromise) {
    wasmPromise = fetch("rv_interp.wasm").then((resp) => {
      if (!resp.ok) throw new Error("Failed to fetch rv_interp.wasm (" + resp.status + ")");
      return resp.arrayBuffer();
    }).then((buf) => WebAssembly.compile(buf));
  }
  return wasmPromise;
}

onmessage = async (event) => {
  const { elf, flags = [], progArgs = [], extraFiles = [], stdin = "", tccRun = false } = event.data;
  outBuf = "";
  try {
    const mod = await getModule();
    const runFiles = [...extraFiles];
    if (tccRun) {
      runFiles.push({ name: "prog.c", bytes: encoder.encode(stdin || "") });
    }
    const args = ["rv_interp", ...flags, "prog.elf", ...progArgs];
    const wasi = makeWasi(args, elf, runFiles, tccRun ? "" : stdin);
    const inst = await WebAssembly.instantiate(mod, { wasi_snapshot_preview1: wasi });
    memory = inst.exports.memory;
    let code = 0;
    try {
      inst.exports._start();
    } catch (e) {
      if (e instanceof ProcExit) code = e.code;
      else throw e;
    }
    flush();

    if (tccRun && code === 0 && wasi._files.has("out.elf")) {
      const outEntry = wasi._files.get("out.elf");
      const outBytes = outEntry.data.slice(0, outEntry.size);
      postMessage({ type: "output", text: `[tcc] compiled out.elf (${outBytes.length} bytes), executing...\n` });
      const args2 = ["rv_interp", ...flags, "prog.elf"];
      const wasi2 = makeWasi(args2, outBytes, [], "");
      const inst2 = await WebAssembly.instantiate(mod, { wasi_snapshot_preview1: wasi2 });
      memory = inst2.exports.memory;
      try {
        inst2.exports._start();
      } catch (e) {
        if (e instanceof ProcExit) code = e.code;
        else throw e;
      }
      flush();
    }

    postMessage({ type: "done", code, message: code === 0 ? "Finished (exit 0)." : "Exited with code " + code + "." });
  } catch (err) {
    flush();
    postMessage({ type: "done", code: 1, message: "Error: " + (err && err.message ? err.message : String(err)) });
  }
};
