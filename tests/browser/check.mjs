import { chromium } from "playwright-core";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { createSocket } from "node:dgram";
import { once } from "node:events";
import { createInterface } from "node:readline";
import assert from "node:assert/strict";

async function startPage() {
  const http = createServer((_, res) => res.end("<!doctype html><title>WebTransport loopback</title>"));
  http.listen(0, "127.0.0.1");
  await once(http, "listening");
  return [http, "http://127.0.0.1:" + http.address().port];
}
const [app, origin] = await startPage();
const [other, incorrect] = await startPage();
const socket = createSocket("udp4");
socket.bind(0, "127.0.0.1");
await once(socket, "listening");
const port = socket.address().port;
socket.close();
await once(socket, "close");
const echo = spawn(process.argv[2] || "artifacts/echo/Echo", [origin, String(port)]);
const exited = once(echo, "exit");
let log = "";
echo.stderr.on("data", chunk => { process.stderr.write(chunk); log += chunk; });
const ready = once(createInterface({ input: echo.stdout }), "line");
let browser;
const watchdog = setTimeout(() => { echo.kill("SIGKILL"); process.exit(1); }, 45000);
try {
  const [line] = await Promise.race([ready, exited.then(() => { throw Error("Echo exited before READY"); })]);
  const [, url, hash, mode] = line.split(" ");
  assert.equal(mode, "dynamicCode=False");
  browser = await chromium.launch({
    channel: process.env.BROWSER_CHANNEL,
    executablePath: process.env.BROWSER_PATH,
    headless: true
  });
  console.log(browser.version(), mode);
  const page = await browser.newPage();
  page.on("console", msg => { if (msg.type() !== "error") console.log(msg.text()); });
  await page.addInitScript(({hash, url}) => {
    window.connect = (target = url) => {
      const wt = new WebTransport(target, {serverCertificateHashes: [
        {algorithm: "sha-256", value: Uint8Array.from(atob(hash), c => c.charCodeAt(0))}
      ]});
      wt.closed.catch(() => {});
      return wt;
    };
    window.deadline = (promise, label) => Promise.race([promise, new Promise((_, reject) =>
      setTimeout(() => reject(Error("Timeout " + label)), 8000))]);
  }, {hash, url});
  await page.goto(origin);
  const results = await page.evaluate(async () => {
    async function run(tag) {
      const wt = connect();
      await deadline(wt.ready, "CONNECT");
      const writer = wt.datagrams.writable.getWriter();
      const reader = wt.datagrams.readable.getReader();
      const bytes = (size, seq) => Uint8Array.from({length: size}, (_, i) => (i * 59 + tag + seq * 7) & 255);
      const check = (a, b) => {
        if (!b || a.length !== b.length || a.some((v, i) => b[i] !== v)) throw Error("Payload mismatch");
      };
      const stream = await wt.createBidirectionalStream();
      const sent = bytes(33123, 4);
      const send = stream.writable.getWriter();
      const read = stream.readable.getReader();
      const echo = (async () => {
        const received = new Uint8Array(sent.length);
        let length = 0;
        for (;;) {
          const {value, done} = await deadline(read.read(), "stream data or FIN");
          if (done) break;
          received.set(value, length);
          length += value.length;
        }
        check(sent, received.subarray(0, length));
      })();
      for (const part of [sent.slice(0, 1), sent.slice(1, 9), sent.slice(9)]) await send.write(part);
      await send.close();
      await echo;
      check(new TextEncoder().encode("server-push"), (await deadline(reader.read(), "server push")).value);
      const sizes = [28, 64, 256, 512, 1000, 1152];
      for (let i = 0; i < 120; i++) {
        const payload = bytes(sizes[i % sizes.length], i);
        await writer.write(payload);
        check(payload, (await deadline(reader.read(), "datagram " + i)).value);
      }
      wt.close();
      await deadline(wt.closed, "session close");
      return {tag, streamBytes: sent.length, serverPush: true, datagrams: 120};
    }
    const results = await Promise.all([run(1), run(111)]);
    results.push(await run(222));
    return results;
  });
  console.log(results);
  async function reject(target, status) {
    await page.evaluate(async target => {
      const wt = connect(target);
      if (await deadline(wt.ready.then(() => true, () => false), "rejection")) throw Error("Unexpected success");
    }, target);
    assert.ok(log.includes("status=" + status), "Missing server rejection " + status);
  }
  await reject(url + "/missing", 404);
  await page.goto(incorrect);
  await reject(url, 403);
  assert.equal(log.match(/status=200/g)?.length, 3);
  assert.ok(!log.includes("Invalid request frame"));
  console.log("PASS path and origin checks");
  await page.goto(origin);
  await page.evaluate(async () => {
    window.active = connect();
    await deadline(active.ready, "active shutdown");
    const stream = await active.createBidirectionalStream();
    await stream.writable.getWriter().write(new Uint8Array([0, 255]));
    await deadline(stream.readable.getReader().read(), "active stream");
  });
  echo.stdin.end("\n");
  await page.evaluate(() => deadline(active.closed.catch(() => {}), "server shutdown"));
  assert.equal((await exited)[0], 0);
  console.log("PASS shutdown with an open stream");
} finally {
  await browser?.close();
  app.close();
  other.close();
  if (!echo.stdin.writableEnded) echo.stdin.end("\n");
  const [code] = await exited;
  clearTimeout(watchdog);
  assert.equal(code, 0, "Server exit");
}
