/* Лабораторна №4 · Протокол Діффі-Хеллмана і атака MITM
   Математику бере з dh.js, повідомлення шифрує AES-256-GCM через Web Crypto. */
(() => {
  const $ = (id) => document.getElementById(id);
  const D = window.DH;
  const randomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));
  const esc = (s) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);

  // Число з підказкою: довге скорочується, повне значення видно при наведенні
  const num = (n) => `<span class="num" title="${n}">${D.short(n)}</span>`;
  const hex = (bytes, keep = 16) => {
    const s = [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
    return s.length > keep * 2 ? `${s.slice(0, keep)}…${s.slice(-8)}` : s;
  };

  let params = null;

  // ---------- AES-256-GCM з ключем SHA-256(K) ----------
  const hasCrypto = !!(window.crypto && crypto.subtle);

  async function aesKey(K) {
    const digest = await crypto.subtle.digest("SHA-256", D.toBytes(K));
    const key = await crypto.subtle.importKey("raw", digest, "AES-GCM", false, ["encrypt", "decrypt"]);
    return { key, fingerprint: hex(new Uint8Array(digest), 8) };
  }

  async function encrypt(text, K) {
    const { key } = await aesKey(K);
    const iv = randomBytes(12);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(text)));
    return { iv, ct };
  }

  async function decrypt(msg, K) {
    const { key } = await aesKey(K);
    try {
      const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: msg.iv }, key, msg.ct);
      return { ok: true, text: new TextDecoder().decode(pt) };
    } catch {
      return { ok: false, text: "помилка: ключ не підходить або дані змінено" };
    }
  }

  // ---------- Параметри ----------
  function parseBig(id, name) {
    const raw = $(id).value.replace(/\s+/g, "");
    if (!/^(0x[0-9a-f]+|\d+)$/i.test(raw)) throw new Error(`${name}: потрібне ціле додатне число.`);
    return BigInt(raw);
  }

  function fillSecrets(p, preset) {
    const pick = (k) => (preset && preset[k] !== undefined ? preset[k] : D.randomSecret(p, randomBytes));
    $("dh-a").value = pick("a");
    $("dh-b").value = pick("b");
    $("dh-m1").value = pick("m1");
    $("dh-m2").value = pick("m2");
  }

  function loadPreset(name) {
    if (name === "custom") return;
    const preset = D.PRESETS[name];
    $("dh-p").value = preset.p.toString();
    $("dh-g").value = preset.g.toString();
    fillSecrets(preset.p, preset);
  }

  function readParams() {
    const p = parseBig("dh-p", "p");
    const g = parseBig("dh-g", "g");
    if (p < 5n) throw new Error("p має бути більшим за 4.");
    if (!D.isProbablePrime(p)) throw new Error("p не є простим числом.");
    if (g < 2n || g >= p - 1n) throw new Error("g має бути в межах від 2 до p − 2.");
    const out = { p, g };
    for (const [id, key, name] of [["dh-a", "a", "a"], ["dh-b", "b", "b"], ["dh-m1", "m1", "m₁"], ["dh-m2", "m2", "m₂"]]) {
      out[key] = parseBig(id, name);
      if (out[key] < 1n || out[key] > p - 1n) throw new Error(`${name} має бути в межах від 1 до p − 1.`);
    }
    out.msg = $("dh-msg").value || "Привіт, Бобе!";
    out.fake = $("dh-fake").value || "Привіт від Меллорі!";
    return out;
  }

  // ---------- Покрокова діаграма ----------
  const sequences = {
    mitm: { el: "mitm-seq", counter: "mitm-counter", shown: 0, total: 0 },
  };

  const msg = (dir, html) => `<div class="msg msg-${dir}">${dir === "left" ? '<span class="arrow">←</span>' : ""}<span>${html}</span>${dir === "right" ? '<span class="arrow">→</span>' : ""}</div>`;
  const badge = (ok, html) => `<div class="badge ${ok ? "badge-ok" : "badge-bad"}">${html}</div>`;

  function drawSeq(name, heads, steps) {
    const seq = sequences[name];
    let html = `<div class="seq-row seq-head"><div>${heads[0]}</div><div>${heads[1]}</div><div>${heads[2]}</div></div>`;
    steps.forEach((s, i) => {
      html += `<div class="seq-step" data-i="${i}" hidden>
        <div class="seq-title"><span class="seq-n">${i + 1}</span>${s.title}</div>
        <div class="seq-row">
          <div class="cell cell-left">${s.left || ""}</div>
          <div class="cell cell-mid">${s.mid || ""}</div>
          <div class="cell cell-right">${s.right || ""}</div>
        </div>
        ${s.know ? `<p class="know">${s.know}</p>` : ""}
      </div>`;
    });
    $(seq.el).innerHTML = html;
    seq.total = steps.length;
    showSteps(name, seq.shown || 1);
  }

  function showSteps(name, n) {
    const seq = sequences[name];
    seq.shown = Math.max(1, Math.min(n, seq.total));
    $(seq.el).querySelectorAll(".seq-step").forEach((el) => {
      const i = Number(el.dataset.i);
      el.hidden = i >= seq.shown;
      el.classList.toggle("latest", i === seq.shown - 1);
    });
    $(seq.counter).textContent = `Крок ${seq.shown} з ${seq.total}`;
  }

  document.querySelectorAll("[data-seq]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const name = btn.dataset.seq;
      const seq = sequences[name];
      if (btn.dataset.act === "next") showSteps(name, seq.shown + 1);
      if (btn.dataset.act === "all") showSteps(name, seq.total);
      if (btn.dataset.act === "reset") showSteps(name, 1);
      const latest = $(seq.el).querySelector(".seq-step.latest");
      if (btn.dataset.act === "next" && latest) latest.scrollIntoView({ block: "nearest", behavior: "smooth" });
    });
  });

  // ---------- Протокол: степер і панель «Хто що знає» ----------
  const proto = { i: 0, steps: [], values: {} };
  // тип фішки задає колір: відкрите число, секрет, спільний ключ або текст
  const TOKENS = [
    ["p", "pub"], ["g", "pub"], ["a", "sec"], ["b", "sec"],
    ["A", "pub"], ["B", "pub"], ["K", "key"], ["C", "pub"], ["M", "key"],
  ];
  const TOKEN_TITLE = { C: "шифротекст", M: "текст повідомлення" };

  async function buildProtocol(P) {
    const { p, g, a, b } = P;
    const r = D.exchange(P);
    const v = { p, g, a, b, A: r.A, B: r.B, K: r.kAlice };
    const pow = (base, e) => `${num(base)}<sup>${D.short(e, 6)}</sup> mod ${num(p)}`;

    const steps = [
      {
        name: "Параметри",
        actor: "Аліса і Боб домовляються відкрито",
        formula: `p = ${num(p)}<br>g = ${num(g)}`,
        text: "Аліса і Боб вибирають просте число p і генератор g. Ці числа нікого не захищають, тому їх можна надсилати відкрито, і Єва їх теж знає.",
        know: { alice: ["p", "g"], bob: ["p", "g"], eve: ["p", "g"] },
      },
      {
        name: "Секрети",
        actor: "Кожен вибирає своє число й нікому його не надсилає",
        formula: `a = ${num(a)}<span class="f-sep"></span>b = ${num(b)}`,
        text: "Аліса вибирає випадкове число a, Боб вибирає b. Ці числа ніколи не потрапляють у мережу, тому Єва їх не бачить.",
        know: { alice: ["a"], bob: ["b"] },
      },
      {
        name: "Аліса надсилає A",
        actor: "Аліса обчислює A і надсилає Бобу",
        route: ["alice", "bob"],
        formula: `A = g<sup>a</sup> mod p = ${pow(g, a)} = <b>${num(r.A)}</b>`,
        text: "Обчислити A за відомим a легко. Знайти a за відомим A майже неможливо, коли p велике. Тому Аліса може відкрито надіслати A, і Єва теж його отримає.",
        know: { alice: ["A"], bob: ["A"], eve: ["A"] },
      },
      {
        name: "Боб надсилає B",
        actor: "Боб обчислює B і надсилає Алісі",
        route: ["bob", "alice"],
        formula: `B = g<sup>b</sup> mod p = ${pow(g, b)} = <b>${num(r.B)}</b>`,
        text: "Боб робить те саме зі своїм секретом b. Тепер Єва знає p, g, A і B.",
        know: { alice: ["B"], bob: ["B"], eve: ["B"] },
      },
      {
        name: "Спільний ключ",
        actor: "Кожен обчислює K окремо, мережею нічого не йде",
        formula: `Аліса: K = B<sup>a</sup> mod p = ${pow(r.B, a)} = <b>${num(r.kAlice)}</b><br>Боб: K = A<sup>b</sup> mod p = ${pow(r.A, b)} = <b>${num(r.kBob)}</b>`,
        text: `Числа вийшли ${r.kAlice === r.kBob ? "однакові" : "різні, перевір параметри"}, бо B<sup>a</sup> = (g<sup>b</sup>)<sup>a</sup> = g<sup>ab</sup> і A<sup>b</sup> = (g<sup>a</sup>)<sup>b</sup> = g<sup>ab</sup>. Єва має A і B, але для K їй потрібне a або b.`,
        know: { alice: ["K"], bob: ["K"] },
      },
    ];

    if (hasCrypto) {
      const { fingerprint } = await aesKey(r.kAlice);
      const sent = await encrypt(P.msg, r.kAlice);
      const got = await decrypt(sent, r.kBob);
      v.C = hex(sent.ct, 8);
      v.M = P.msg.length > 18 ? P.msg.slice(0, 16) + "…" : P.msg;
      steps.push({
        name: "Повідомлення",
        actor: "Аліса шифрує повідомлення ключем K і надсилає Бобу",
        route: ["alice", "bob"],
        formula: `C = AES-256-GCM(SHA-256(K), M)<br><span class="f-small">ключ шифру ${fingerprint}…, шифротекст ${hex(sent.ct)}</span>`,
        text: `Аліса шифрує «${esc(P.msg)}». Боб розшифровує своїм K і отримує «${esc(got.text)}». Єва бачить лише шифротекст C, бо не знає K.`,
        know: { alice: ["M", "C"], bob: ["C", "M"], eve: ["C"] },
      });
    }

    proto.steps = steps;
    proto.values = v;
    proto.i = 0;
    $("proto-stepper").innerHTML = steps.map((st, i) =>
      `<li><button data-step="${i}"><span class="st-n">${i + 1}</span>${st.name}</button></li>`).join("");
    showProto(0);
  }

  function knownAt(who, i) {
    const set = new Set();
    proto.steps.slice(0, i + 1).forEach((st) => (st.know[who] || []).forEach((t) => set.add(t)));
    return set;
  }

  function knowBox(who, title, i, note) {
    const known = knownAt(who, i);
    const fresh = new Set(proto.steps[i].know[who] || []);
    const items = TOKENS.filter(([t]) => proto.values[t] !== undefined).map(([t, kind]) => {
      const has = known.has(t);
      const val = has ? (typeof proto.values[t] === "bigint" ? D.short(proto.values[t], 6) : proto.values[t]) : "?";
      return `<span class="tok tok-${kind}${has ? "" : " tok-no"}${fresh.has(t) ? " tok-new" : ""}" title="${TOKEN_TITLE[t] || t}">
        <b>${t}</b><span>${esc(String(val))}</span></span>`;
    }).join("");
    return `<div class="know-box know-${who}"><h4>${title}</h4><div class="toks">${items}</div>${note ? `<p class="know-note">${note}</p>` : ""}</div>`;
  }

  function showProto(i) {
    const n = proto.steps.length;
    proto.i = Math.max(0, Math.min(i, n - 1));
    const st = proto.steps[proto.i];
    $("proto-stepper").querySelectorAll("li").forEach((li, k) => {
      li.classList.toggle("done", k < proto.i);
      li.classList.toggle("now", k === proto.i);
    });
    const names = { alice: "Аліса", bob: "Боб" };
    const route = st.route
      ? `<div class="route"><span class="r-${st.route[0]}">${names[st.route[0]]}</span><span class="r-line"><i>Єва читає</i></span><span class="r-${st.route[1]}">${names[st.route[1]]}</span></div>`
      : "";
    $("proto-stage").innerHTML = `
      <p class="stage-actor">Крок ${proto.i + 1}. ${st.actor}</p>
      ${route}
      <div class="formula">${st.formula}</div>
      <p class="stage-text">${st.text}</p>`;
    const eveKnowsK = knownAt("eve", proto.i).has("K");
    const last = proto.i === n - 1;
    $("proto-know").innerHTML =
      knowBox("alice", "Аліса", proto.i) +
      knowBox("eve", "Єва, слухає мережу", proto.i, last && !eveKnowsK ? "Єва знає все, що пройшло мережею, але не знає K." : "") +
      knowBox("bob", "Боб", proto.i);
    $("proto-counter").textContent = `Крок ${proto.i + 1} з ${n}`;
    $("proto-prev").disabled = proto.i === 0;
    $("proto-next").disabled = last;
  }

  $("proto-prev").addEventListener("click", () => showProto(proto.i - 1));
  $("proto-next").addEventListener("click", () => showProto(proto.i + 1));
  $("proto-stepper").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-step]");
    if (btn) showProto(Number(btn.dataset.step));
  });

  // ---------- MITM ----------
  async function buildMitm(P) {
    const { p, g, a, b, m1, m2 } = P;
    const r = D.mitm(P);
    const steps = [
      {
        title: "Відкриті параметри",
        left: "Отримує p і g",
        mid: `p = ${num(p)}<br>g = ${num(g)}`,
        right: "Отримує p і g",
      },
      {
        title: "Усі вибирають секретні числа",
        left: `a = ${num(a)}`,
        mid: `m₁ = ${num(m1)} (для Боба)<br>m₂ = ${num(m2)} (для Аліси)`,
        right: `b = ${num(b)}`,
      },
      {
        title: "Меллорі перехоплює A і підміняє його",
        left: `A = gᵃ mod p = <b>${num(r.A)}</b><br>Надсилає A Бобу`,
        mid: `Перехоплює A = ${num(r.A)}<br>${msg("right", `M₁ = g<sup>m₁</sup> mod p = ${num(r.M1)}`)}`,
        right: `Отримує ${num(r.M1)}<br><span class="muted">і вважає, що це A Аліси</span>`,
      },
      {
        title: "Меллорі перехоплює B і підміняє його",
        left: `Отримує ${num(r.M2)}<br><span class="muted">і вважає, що це B Боба</span>`,
        mid: `Перехоплює B = ${num(r.B)}<br>${msg("left", `M₂ = g<sup>m₂</sup> mod p = ${num(r.M2)}`)}`,
        right: `B = gᵇ mod p = <b>${num(r.B)}</b><br>Надсилає B Алісі`,
      },
      {
        title: "Кожен обчислює ключ, але з різними співрозмовниками",
        left: `K<sub>A</sub> = M₂ᵃ mod p<br>= <b>${num(r.kAlice)}</b>`,
        mid: `K<sub>A</sub> = A<sup>m₂</sup> mod p = <b>${num(r.kMalloryAlice)}</b><br>K<sub>B</sub> = B<sup>m₁</sup> mod p = <b>${num(r.kMalloryBob)}</b>`,
        right: `K<sub>B</sub> = M₁ᵇ mod p<br>= <b>${num(r.kBob)}</b>`,
        know: "Аліса має спільний ключ з Меллорі, а не з Бобом. Боб так само має спільний ключ з Меллорі.",
      },
    ];

    if (hasCrypto) {
      const fromAlice = await encrypt(P.msg, r.kAlice);
      const read = await decrypt(fromAlice, r.kMalloryAlice);
      const toBob = await encrypt(P.fake, r.kMalloryBob);
      const got = await decrypt(toBob, r.kBob);
      steps.push({
        title: "Меллорі читає і змінює повідомлення",
        left: `Шифрує ключем K<sub>A</sub>:<br>«${esc(P.msg)}»`,
        mid: `${msg("right", `від Аліси <code>${hex(fromAlice.ct)}</code>`)}
              <div class="mallory-note">Розшифровує ключем K<sub>A</sub>: «${esc(read.text)}»<br>Пише нове і шифрує ключем K<sub>B</sub></div>
              ${msg("right", `Бобу <code>${hex(toBob.ct)}</code>`)}`,
        right: `Розшифровує ключем K<sub>B</sub>:<br>«${esc(got.text)}»<br><span class="muted">${got.ok ? "Помилок немає, Боб не бачить підміни" : got.text}</span>`,
      });
    }

    steps.push({
      title: "Результат атаки",
      mid: r.kAlice !== r.kBob
        ? badge(false, `K<sub>A</sub> ≠ K<sub>B</sub>, і Меллорі знає обидва ключі`)
        : badge(false, "Ключі випадково збіглися, але Меллорі все одно їх знає. Згенеруй інші секрети."),
    });
    drawSeq("mitm", ["Аліса", "Меллорі", "Боб"], steps);

    const keyLine = (label, k) => `<p class="key-line"><span>${label}</span><code title="${k}">${D.short(k, 8)}</code></p>`;
    $("mitm-keys").innerHTML = `
      <div class="part part-header"><h3>Аліса</h3>${keyLine("Ключ K<sub>A</sub>", r.kAlice)}<p class="muted">Вважає, що це ключ з Бобом</p></div>
      <div class="part part-payload"><h3>Меллорі</h3>${keyLine("З Алісою K<sub>A</sub>", r.kMalloryAlice)}${keyLine("З Бобом K<sub>B</sub>", r.kMalloryBob)}</div>
      <div class="part part-signature"><h3>Боб</h3>${keyLine("Ключ K<sub>B</sub>", r.kBob)}<p class="muted">Вважає, що це ключ з Алісою</p></div>`;
  }

  // ---------- Єва перебирає a ----------
  let bruteRun = 0;
  async function bruteForce() {
    if (!params) return;
    const { p, g } = params;
    const { A, B, kAlice } = D.exchange(params);
    const box = $("eve-answer");
    const id = ++bruteRun;
    const limit = 5_000_000;
    const deadline = performance.now() + 4000;
    let x = 1n, value = g % p, tried = 0;
    const stats = $("eve-stats");
    const tiles = (t, x, k) => {
      stats.hidden = false;
      stats.innerHTML = `<div class="stat in"><b>${t}</b><span>перевірено значень</span></div>
        <div class="stat out"><b title="${x}">${x}</b><span>знайдений секрет x</span></div>
        <div class="stat out"><b title="${k}">${k}</b><span>ключ K = Bˣ mod p</span></div>`;
    };
    tiles("0", "…", "…");
    box.className = "answer";

    while (tried < limit && performance.now() < deadline) {
      for (let i = 0; i < 2000 && tried < limit; i++) {
        tried++;
        if (value === A) {
          const k = D.modPow(B, x, p);
          tiles(tried.toLocaleString("uk-UA"), D.short(x, 6), D.short(k, 6));
          box.className = "answer err";
          box.innerHTML = `<span class="status">Ключ знайдено за ${tried.toLocaleString("uk-UA")} спроб</span>\n` +
            `Єва знайшла x = ${x}, для якого gˣ mod p = A = ${A}.\n` +
            `${x === params.a ? "Це саме секрет Аліси a." : `Це не секрет Аліси (a = ${params.a}), але gˣ дає те саме A, тому x теж підходить.`}\n` +
            `K = Bˣ mod p = ${k}${k === kAlice ? ", тобто ключ Аліси і Боба." : "."}\n\n` +
            `Для p = ${p} перебір займає мить. Тому на практиці p має довжину щонайменше 2048 біт.`;
          return;
        }
        x++;
        value = (value * g) % p;
      }
      await new Promise((r) => setTimeout(r, 0)); // даємо браузеру оновити сторінку
      if (id !== bruteRun) return;
      tiles(tried.toLocaleString("uk-UA"), "…", "…");
    }

    const bits = D.bitLength(p);
    tiles(tried.toLocaleString("uk-UA"), "не знайдено", "невідомий");
    box.className = "answer ok";
    box.innerHTML = `<span class="status">Ключ не знайдено</span>\n` +
      `За ${tried < limit ? "4 секунди" : "5 млн спроб"} Єва перевірила ${tried.toLocaleString("uk-UA")} значень x.\n` +
      `p має ${bits} біт, тобто можливих значень приблизно 2^${bits}. Перебір усіх займе більше часу, ніж існує Всесвіт.`;
  }

  // ---------- Запуск ----------
  async function apply() {
    try {
      params = readParams();
      $("dh-error").hidden = true;
    } catch (e) {
      $("dh-error").textContent = e.message;
      $("dh-error").hidden = false;
      return;
    }
    bruteRun++;
    $("eve-answer").className = "answer";
    $("eve-stats").hidden = true;
    sequences.mitm.shown = 1;
    await buildProtocol(params);
    await buildMitm(params);
    if (!hasCrypto) {
      $("dh-error").textContent = "Браузер не дає доступу до Web Crypto, тому кроки з шифруванням повідомлення приховано. Відкрий сторінку через http://localhost:3000.";
      $("dh-error").hidden = false;
    }
  }

  $("dh-preset").addEventListener("change", (e) => { loadPreset(e.target.value); apply(); });
  ["dh-p", "dh-g"].forEach((id) => $(id).addEventListener("input", () => { $("dh-preset").value = "custom"; }));
  $("dh-apply").addEventListener("click", apply);
  $("dh-random").addEventListener("click", () => {
    try { fillSecrets(parseBig("dh-p", "p")); apply(); }
    catch (e) { $("dh-error").textContent = e.message; $("dh-error").hidden = false; }
  });
  $("eve-brute").addEventListener("click", bruteForce);

  loadPreset("manual");
  apply();
})();

/* ---------- Термінал у сторінці ----------
   Повторює lab4-demo.js: ті самі кроки й той самий текст логу,
   лише замість TCP-сокетів повідомлення передаються між функціями. */
(() => {
  const $ = (id) => document.getElementById(id);
  const D = window.DH;
  const term = $("term");
  const COLORS = { "Аліса": "t-rose", "Боб": "t-teal", "Меллорі": "t-plum" };
  const MESSAGE = "Бобе, переказую 500 грн на картку 4149 1111 2222 3333";
  const FAKE_CARD = "5375 9999 8888 7777";
  const randomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));
  const esc = (t) => t.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })[c]);
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  let runId = 0;

  // Параметри на вкладці «Параметри» потрібні лише протоколу й атаці
  document.querySelectorAll("#lab4 .tab").forEach((tab) => tab.addEventListener("click", () => {
    document.querySelector("#lab4 .dh-params").hidden = tab.dataset.tab === "dh-terminal";
  }));

  async function line(id, html, cls = "") {
    if (id !== runId) throw new Error("stopped");
    term.insertAdjacentHTML("beforeend", `<div class="t-line ${cls}">${html}</div>`);
    term.scrollTop = term.scrollHeight;
    await sleep(170);
  }
  const who = (name, text) => `<span class="${COLORS[name]}">[${name.padEnd(7, " ")}]</span> ${esc(text)}`;

  async function aes(K) {
    const digest = await crypto.subtle.digest("SHA-256", D.toBytes(K));
    return crypto.subtle.importKey("raw", digest, "AES-GCM", false, ["encrypt", "decrypt"]);
  }
  async function encrypt(text, K) {
    const iv = randomBytes(12);
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await aes(K), new TextEncoder().encode(text));
    return { iv, ct };
  }
  async function decrypt(m, K) {
    return new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: m.iv }, await aes(K), m.ct));
  }

  async function run(command) {
    const id = ++runId;
    const mitm = command.startsWith("mitm");
    const small = command.endsWith("small");
    const params = small ? D.PRESETS.manual : D.PRESETS.rfc;
    const { p, g } = params;
    const secret = (k) => (small ? params[k] : D.randomSecret(p, randomBytes));
    const n = (x) => D.short(x, 10);
    const say = (name, text) => line(id, who(name, text));
    const npm = command.replace("-small", ":small");

    term.innerHTML = "";
    try {
      await line(id, `<span class="t-gray">$</span> npm run ${npm}`);
      await line(id, `<span class="t-gray">&gt; node lab4-demo.js${mitm ? " mitm" : ""}${small ? " --small" : ""}</span>`);
      await line(id, "&nbsp;");
      await line(id, `=== ${mitm ? "Атака «людина посередині»" : "Протокол Діффі-Хеллмана"} ===`, "t-bold");
      await line(id, `p: ${D.bitLength(p)} біт (${n(p)}), g = ${g}`);
      await line(id, "&nbsp;");

      const a = secret("a"), b = secret("b"), m1 = secret("m1"), m2 = secret("m2");
      await say("Боб", "Слухає 127.0.0.1:5000");
      if (mitm) await say("Меллорі", "Слухає 127.0.0.1:5001 і видає себе за Боба");
      const port = mitm ? 5001 : 5000;
      await say("Аліса", `Підключилась до 127.0.0.1:${port}, вважає, що це Боб`);

      // Аліса надсилає A
      const A = D.modPow(g, a, p);
      await say("Аліса", `Секрет a = ${n(a)}. Обчислила A = g^a mod p = ${n(A)} і надсилає його`);

      let aBob = A; // що отримає Боб як «A»
      if (mitm) {
        await say("Меллорі", "Аліса підключилась. Відкриваю окреме з'єднання з Бобом");
        aBob = D.modPow(g, m1, p);
        await say("Меллорі", `Перехопила A = ${n(A)}. Надсилає Бобу M1 = g^m1 mod p = ${n(aBob)}`);
      }
      await say("Боб", mitm ? "Нове з'єднання (насправді від Меллорі)" : "Нове з'єднання від Аліси");
      await say("Боб", `Отримав p (${D.bitLength(p)} біт), g = ${g}, A = ${n(aBob)}`);
      const B = D.modPow(g, b, p);
      await say("Боб", `Секрет b = ${n(b)}. Обчислив B = g^b mod p = ${n(B)} і надсилає його`);
      const kBob = D.modPow(aBob, b, p);
      await say("Боб", `Спільний ключ K = A^b mod p = ${n(kBob)}`);

      let bAlice = B; // що отримає Аліса як «B»
      let kMA, kMB;
      if (mitm) {
        bAlice = D.modPow(g, m2, p);
        kMA = D.modPow(A, m2, p);
        kMB = D.modPow(B, m1, p);
        await say("Меллорі", `Перехопила B = ${n(B)}. Надсилає Алісі M2 = g^m2 mod p = ${n(bAlice)}`);
        await say("Меллорі", `Ключ з Алісою K_A = A^m2 mod p = ${n(kMA)}`);
        await say("Меллорі", `Ключ з Бобом  K_B = B^m1 mod p = ${n(kMB)}`);
      }
      const kAlice = D.modPow(bAlice, a, p);
      await say("Аліса", `Отримала B = ${n(bAlice)}. Спільний ключ K = B^a mod p = ${n(kAlice)}`);

      // Повідомлення
      await say("Аліса", `Шифрує ключем SHA-256(K) і надсилає: «${MESSAGE}»`);
      let packet = await encrypt(MESSAGE, kAlice);
      if (mitm) {
        const read = await decrypt(packet, kMA);
        await say("Меллорі", `Розшифрувала ключем K_A: «${read}»`);
        const fake = read.replace(/\d{4} \d{4} \d{4} \d{4}/, FAKE_CARD);
        await say("Меллорі", `Шифрує ключем K_B і пересилає Бобу: «${fake}»`);
        packet = await encrypt(fake, kMB);
      }
      const got = await decrypt(packet, kBob);
      await say("Боб", `Розшифрував повідомлення: «${got}»`);
      await say("Аліса", "Отримала підтвердження доставки");

      await line(id, "&nbsp;");
      await line(id, "=== Підсумок ===", "t-bold");
      await line(id, `Ключ Аліси:  ${n(kAlice)}`);
      await line(id, `Ключ Боба:   ${n(kBob)}`);
      if (mitm) {
        await line(id, `Меллорі знає ключ Аліси: ${kMA === kAlice ? "так" : "ні"}`);
        await line(id, `Меллорі знає ключ Боба:  ${kMB === kBob ? "так" : "ні"}`);
        await line(id, `Аліса надіслала: «${esc(MESSAGE)}»`);
        await line(id, `Боб отримав:     «${esc(got)}»`, "t-rose");
        await line(id, "Порушено конфіденційність (Меллорі прочитала текст), цілісність (текст змінено) і автентичність (Аліса й Боб говорили з Меллорі).");
      } else {
        await line(id, kAlice === kBob ? "Ключі однакові. Боб отримав повідомлення без змін." : "Ключі різні!", "t-teal");
      }
      await line(id, `<span class="t-gray">$</span> <span class="t-cursor"></span>`);
    } catch (e) {
      if (e.message !== "stopped") await line(id, `Помилка: ${esc(e.message)}`, "t-rose");
    }
  }

  document.querySelectorAll("[data-term]").forEach((btn) => btn.addEventListener("click", () => run(btn.dataset.term)));
  $("term-clear").addEventListener("click", () => { runId++; term.innerHTML = '<span class="t-gray">Вибери команду вище.</span>'; });
})();
