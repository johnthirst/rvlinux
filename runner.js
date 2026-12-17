"use strict";

const sampleSelect = document.getElementById("sample");
const elfInput = document.getElementById("elffile");
const dataInput = document.getElementById("datafiles");
const argsInput = document.getElementById("args");
const optTime = document.getElementById("opt-time");
const stdinBox = document.getElementById("stdin-box");
const stdinInput = document.getElementById("stdin");
const runButton = document.getElementById("run");
const stopButton = document.getElementById("stop");
const clearButton = document.getElementById("clear");
const statusEl = document.getElementById("status");
const outputEl = document.getElementById("output");

let worker = null;
let runId = 0;

const PRESETS = {
  "samples/01_asm_hello": { args: "", stdin: "", openStdin: false },
  "samples/02_hello": { args: "foo bar", stdin: "", openStdin: false },
  "samples/03_compute": { args: "", stdin: "", openStdin: false },
  "samples/lua_rv64": {
    args: "-",
    stdin: 'print("Lua 5.4 on RV64 inside WebAssembly!")\nfor i = 1, 6 do\n  print(string.format("%d^2 = %d", i, i*i))\nend\n',
    openStdin: true
  },
  "samples/micropython_rv64": {
    args: "-c \"print('MicroPython on RV64 in WASM:', [x*x for x in range(1, 7)])\"",
    stdin: "",
    openStdin: false
  },
  "samples/mruby_rv64": {
    args: "-",
    stdin: 'puts "mruby on RV64 inside WebAssembly!"\n(1..6).each { |i| puts "#{i}^2 = #{i * i}" }\n',
    openStdin: true
  },
  "samples/sqlite3_rv64": {
    args: ":memory:",
    stdin: "CREATE TABLE items(name TEXT, qty INT, price INT);\nINSERT INTO items VALUES('widget',10,25),('gadget',5,100),('gizmo',20,15);\nSELECT name, qty * price AS total FROM items ORDER BY total DESC;\nSELECT 'GRAND TOTAL:', SUM(qty * price) FROM items;\n",
    openStdin: true
  },
  "samples/tcc_rv64": {
    args: "-nostdlib -static -o out.elf prog.c",
    stdin: 'static long rv_write(int fd, const void *buf, long len) {\n  register long a0 __asm__("a0") = fd;\n  register long a1 __asm__("a1") = (long)buf;\n  register long a2 __asm__("a2") = len;\n  register long a7 __asm__("a7") = 64;\n  __asm__ volatile ("ecall" : "+r"(a0) : "r"(a1), "r"(a2), "r"(a7) : "memory");\n  return a0;\n}\nstatic void rv_exit(int code) {\n  register long a0 __asm__("a0") = code;\n  register long a7 __asm__("a7") = 93;\n  __asm__ volatile ("ecall" : : "r"(a0), "r"(a7));\n}\nstatic void print_int(long n) {\n  char buf[24]; int k = 24;\n  if (n == 0) { rv_write(1, "0", 1); return; }\n  while (n > 0) { buf[--k] = (char)(\'0\' + (n % 10)); n /= 10; }\n  rv_write(1, buf + k, 24 - k);\n}\nvoid _start(void) {\n  int i; long sum = 0;\n  for (i = 1; i <= 10; i++) sum += i;\n  rv_write(1, "TCC compiled RV64 ELF OK! 1+2+...+10 = ", 39);\n  print_int(sum);\n  rv_write(1, "\\n", 1);\n  rv_exit(sum == 55 ? 0 : 1);\n}\n',
    openStdin: true
  },
  "samples/dfrotz_rv64": {
    args: "-m -p -s 12345",
    stdin: "open mailbox\ntake leaflet\nread leaflet\nquit\ny\n",
    openStdin: true
  }
};

function splitArgs(str) {
  const out = [];
  let cur = "", inS = false, inD = false, tok = false;
  for (let i = 0; i < str.length; i++) {
    const c = str[i];
    if (inS) {
      if (c === "'") inS = false;
      else cur += c;
    } else if (inD) {
      if (c === '"') inD = false;
      else if (c === "\\" && i + 1 < str.length) cur += str[++i];
      else cur += c;
    } else if (c === "'") {
      inS = true; tok = true;
    } else if (c === '"') {
      inD = true; tok = true;
    } else if (/\s/.test(c)) {
      if (tok) { out.push(cur); cur = ""; tok = false; }
    } else {
      cur += c; tok = true;
    }
  }
  if (tok) out.push(cur);
  return out;
}

function finish(message) {
  runId++;
  if (worker) worker.terminate();
  worker = null;
  runButton.disabled = false;
  stopButton.disabled = true;
  statusEl.textContent = message;
}

elfInput.addEventListener("change", () => {
  if (elfInput.files.length > 0) {
    statusEl.textContent = "Loaded ELF: " + elfInput.files[0].name;
  }
});

sampleSelect.addEventListener("change", () => {
  elfInput.value = "";
  const p = PRESETS[sampleSelect.value];
  if (p) {
    argsInput.value = p.args;
    stdinInput.value = p.stdin;
    stdinBox.open = p.openStdin;
  }
  statusEl.textContent = "Selected sample: " + sampleSelect.value;
});

clearButton.addEventListener("click", () => {
  outputEl.textContent = "";
});

runButton.addEventListener("click", async () => {
  runButton.disabled = true;
  stopButton.disabled = false;
  outputEl.textContent = "";
  statusEl.textContent = "Loading RV64 binary...";
  const currentRun = ++runId;

  try {
    let elfBytes;
    let label;
    if (elfInput.files.length > 0) {
      const file = elfInput.files[0];
      label = file.name;
      elfBytes = await file.arrayBuffer();
    } else {
      label = sampleSelect.value;
      const resp = await fetch(sampleSelect.value);
      if (!resp.ok) throw new Error("Failed to fetch " + sampleSelect.value + " (" + resp.status + ")");
      elfBytes = await resp.arrayBuffer();
    }
    if (currentRun !== runId) return;

    const flags = ["--workdir", "."];
    if (optTime.checked) flags.push("--time");

    const extraFiles = [];
    const transfers = [elfBytes];
    const progArgs = splitArgs(argsInput.value || "");
    for (const df of dataInput.files) {
      const dbytes = await df.arrayBuffer();
      if (currentRun !== runId) return;
      extraFiles.push({ name: df.name, bytes: dbytes });
      transfers.push(dbytes);
      if (sampleSelect.value.includes("dfrotz") && !progArgs.includes(df.name)) {
        progArgs.push(df.name);
      }
    }

    worker = new Worker("rvlinux-worker.js");
    worker.onmessage = ({ data }) => {
      if (currentRun !== runId) return;
      if (data.type === "output") outputEl.append(document.createTextNode(data.text));
      else if (data.type === "done") finish(data.message);
    };
    worker.onerror = (event) => {
      event.preventDefault();
      if (currentRun === runId) finish("Error: " + event.message);
    };
    statusEl.textContent = "Running " + label + "...";
    const tccRun = (elfInput.files.length === 0 && sampleSelect.value.includes("tcc_rv64"));
    worker.postMessage({ elf: elfBytes, flags, progArgs, extraFiles, stdin: stdinInput.value || "", tccRun }, transfers);
  } catch (error) {
    if (currentRun === runId) finish("Error: " + error.message);
  }
});

stopButton.addEventListener("click", () => finish("Stopped."));
