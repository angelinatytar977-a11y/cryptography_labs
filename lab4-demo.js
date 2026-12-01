// =============================================
// Лабораторна №4
// Протокол Діффі-Хеллмана і атака «людина посередині» через TCP на localhost.
//
//   node lab4-demo.js            звичайний обмін: Аліса → Боб (порт 5000)
//   node lab4-demo.js mitm       атака: Аліса → Меллорі (порт 5001) → Боб (порт 5000)
//   додай --small, щоб узяти числа з методички (p = 331, g = 204)
//
// Аліса, Боб і Меллорі працюють як окремі мережеві вузли й обмінюються
// рядками JSON через сокети. Повідомлення шифрує AES-256-GCM, ключ шифру = SHA-256(K).
// =============================================

const net = require("net");
const crypto = require("crypto");
const DH = require("./public/js/dh.js");

const MITM = process.argv.includes("mitm");
const SMALL = process.argv.includes("--small");
const BOB_PORT = 5000;
const MALLORY_PORT = 5001;

const MESSAGE = "Бобе, переказую 500 грн на картку 4149 1111 2222 3333";
const FAKE_CARD = "5375 9999 8888 7777";

// ---------- Вивід у термінал ----------
const COLORS = { "Аліса": 35, "Боб": 36, "Меллорі": 31, "Мережа": 90 };
const log = (who, text) => console.log(`\x1b[${COLORS[who]}m[${who.padEnd(7)}]\x1b[0m ${text}`);
const n = (x) => DH.short(x, 10);

// ---------- Спільні функції ----------
const params = SMALL ? DH.PRESETS.manual : DH.PRESETS.rfc;
const { p, g } = params;
const secret = (name) => (SMALL ? params[name] : DH.randomSecret(p, crypto.randomBytes));

function aesKey(K) {
  return crypto.createHash("sha256").update(DH.toBytes(K)).digest();
}

function encrypt(text, K) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", aesKey(K), iv);
  const ct = Buffer.concat([cipher.update(text, "utf8"), cipher.final()]);
  return { iv: iv.toString("hex"), ct: ct.toString("hex"), tag: cipher.getAuthTag().toString("hex") };
}

function decrypt(msg, K) {
  const decipher = crypto.createDecipheriv("aes-256-gcm", aesKey(K), Buffer.from(msg.iv, "hex"));
  decipher.setAuthTag(Buffer.from(msg.tag, "hex"));
  return Buffer.concat([decipher.update(Buffer.from(msg.ct, "hex")), decipher.final()]).toString("utf8");
}

// Надсилання і читання рядків JSON через сокет
const send = (socket, obj) => socket.write(JSON.stringify(obj, (k, v) => (typeof v === "bigint" ? v.toString() : v)) + "\n");

function onMessages(socket, handler) {
  let buffer = "";
  socket.on("data", (chunk) => {
    buffer += chunk.toString("utf8");
    let i;
    while ((i = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, i);
      buffer = buffer.slice(i + 1);
      if (line) handler(JSON.parse(line));
    }
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const results = {};

// ---------- Боб: сервер на порту 5000 ----------
function startBob() {
  const b = secret("b");
  const server = net.createServer((socket) => {
    log("Боб", `Нове з'єднання з ${socket.remoteAddress}:${socket.remotePort}`);
    let K;
    onMessages(socket, (m) => {
      if (m.type === "hello") {
        const peerA = BigInt(m.A);
        log("Боб", `Отримав p (${DH.bitLength(BigInt(m.p))} біт), g = ${m.g}, A = ${n(peerA)}`);
        const B = DH.modPow(g, b, p);
        log("Боб", `Секрет b = ${n(b)}. Обчислив B = g^b mod p = ${n(B)} і надсилає його`);
        send(socket, { type: "reply", B });
        K = DH.modPow(peerA, b, p);
        results.bob = K;
        log("Боб", `Спільний ключ K = A^b mod p = ${n(K)}`);
      }
      if (m.type === "data") {
        try {
          const text = decrypt(m, K);
          results.bobText = text;
          log("Боб", `Розшифрував повідомлення: «${text}»`);
          send(socket, { type: "ack" });
        } catch {
          log("Боб", "Не вдалося розшифрувати: ключ не підходить або дані змінено");
        }
      }
    });
  });
  return new Promise((resolve) => server.listen(BOB_PORT, "127.0.0.1", () => {
    log("Боб", `Слухає 127.0.0.1:${BOB_PORT}`);
    resolve(server);
  }));
}

// ---------- Меллорі: сервер на порту 5001, пересилає трафік Бобу ----------
function startMallory() {
  const m1 = secret("m1");
  const m2 = secret("m2");
  const server = net.createServer((alice) => {
    log("Меллорі", `Аліса підключилась. Відкриваю окреме з'єднання з Бобом`);
    const bob = net.connect(BOB_PORT, "127.0.0.1");
    let kAlice, kBob;

    onMessages(alice, (m) => {
      if (m.type === "hello") {
        const A = BigInt(m.A);
        kAlice = DH.modPow(A, m2, p);
        const M1 = DH.modPow(g, m1, p);
        log("Меллорі", `Перехопила A = ${n(A)}. Надсилає Бобу M1 = g^m1 mod p = ${n(M1)}`);
        send(bob, { ...m, A: M1 });
      }
      if (m.type === "data") {
        const text = decrypt(m, kAlice);
        results.malloryRead = text;
        log("Меллорі", `Розшифрувала ключем K_A: «${text}»`);
        const fake = /\d{4} \d{4} \d{4} \d{4}/.test(text) ? text.replace(/\d{4} \d{4} \d{4} \d{4}/, FAKE_CARD) : text + " (змінено)";
        log("Меллорі", `Шифрує ключем K_B і пересилає Бобу: «${fake}»`);
        send(bob, { type: "data", ...encrypt(fake, kBob) });
      }
    });

    onMessages(bob, (m) => {
      if (m.type === "reply") {
        const B = BigInt(m.B);
        kBob = DH.modPow(B, m1, p);
        const M2 = DH.modPow(g, m2, p);
        log("Меллорі", `Перехопила B = ${n(B)}. Надсилає Алісі M2 = g^m2 mod p = ${n(M2)}`);
        send(alice, { type: "reply", B: M2 });
        results.malloryA = kAlice;
        results.malloryB = kBob;
        log("Меллорі", `Ключ з Алісою K_A = A^m2 mod p = ${n(kAlice)}`);
        log("Меллорі", `Ключ з Бобом  K_B = B^m1 mod p = ${n(kBob)}`);
      }
      if (m.type === "ack") send(alice, m);
    });
  });
  return new Promise((resolve) => server.listen(MALLORY_PORT, "127.0.0.1", () => {
    log("Меллорі", `Слухає 127.0.0.1:${MALLORY_PORT} і видає себе за Боба`);
    resolve(server);
  }));
}

// ---------- Аліса: клієнт ----------
function runAlice(port) {
  return new Promise((resolve) => {
    const a = secret("a");
    const socket = net.connect(port, "127.0.0.1", () => {
      log("Аліса", `Підключилась до 127.0.0.1:${port}, вважає, що це Боб`);
      const A = DH.modPow(g, a, p);
      log("Аліса", `Секрет a = ${n(a)}. Обчислила A = g^a mod p = ${n(A)} і надсилає його`);
      send(socket, { type: "hello", p, g, A });
    });
    let K;
    onMessages(socket, async (m) => {
      if (m.type === "reply") {
        const B = BigInt(m.B);
        K = DH.modPow(B, a, p);
        results.alice = K;
        log("Аліса", `Отримала B = ${n(B)}. Спільний ключ K = B^a mod p = ${n(K)}`);
        await sleep(150);
        log("Аліса", `Шифрує ключем SHA-256(K) і надсилає: «${MESSAGE}»`);
        send(socket, { type: "data", ...encrypt(MESSAGE, K) });
      }
      if (m.type === "ack") {
        log("Аліса", "Отримала підтвердження доставки");
        socket.end();
        resolve();
      }
    });
  });
}

// ---------- Сценарій ----------
(async () => {
  console.log(`\n=== ${MITM ? "Атака «людина посередині»" : "Протокол Діффі-Хеллмана"} ===`);
  console.log(`p: ${DH.bitLength(p)} біт (${n(p)}), g = ${g}\n`);

  const servers = [await startBob()];
  if (MITM) servers.push(await startMallory());
  await sleep(100);
  await runAlice(MITM ? MALLORY_PORT : BOB_PORT);
  await sleep(200);

  console.log("\n=== Підсумок ===");
  console.log(`Ключ Аліси:  ${n(results.alice)}`);
  console.log(`Ключ Боба:   ${n(results.bob)}`);
  if (MITM) {
    console.log(`Меллорі знає ключ Аліси: ${results.malloryA === results.alice ? "так" : "ні"}`);
    console.log(`Меллорі знає ключ Боба:  ${results.malloryB === results.bob ? "так" : "ні"}`);
    console.log(`Аліса надіслала: «${MESSAGE}»`);
    console.log(`Боб отримав:     «${results.bobText}»`);
    console.log("Порушено конфіденційність (Меллорі прочитала текст), цілісність (текст змінено) і автентичність (Аліса й Боб говорили з Меллорі).");
  } else {
    console.log(results.alice === results.bob
      ? "Ключі однакові. Боб отримав повідомлення без змін."
      : "Ключі різні!");
  }
  console.log("");
  servers.forEach((s) => s.close());
  process.exit(0); // відкриті сокети інакше не дають Node завершитися
})();
