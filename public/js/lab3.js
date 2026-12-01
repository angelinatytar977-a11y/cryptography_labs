/* Лабораторна №3 · S-DES
   Обчислення бере з sdes.js, а тут лише показує всі проміжні значення. */
(() => {
  const $ = (id) => document.getElementById(id);
  const S = window.SDES;
  const BOXES = S.SBOX_MANUAL;

  // Криптограми всіх варіантів з методички
  const VARIANTS = [
    "11101101", "10010110", "10110101", "01011000", "01001000",
    "11010011", "00110100", "00110110", "10100110", "11111000",
    "00011010", "01110011", "11100011", "01111101", "01011011",
    "01010110", "00101011", "10010011", "10011100", "00010011",
    "01001110", "11010110", "00011001", "11010000", "00100001",
  ];
  const MY_VARIANT = 22;
  const KEY = "0011011101";
  let last = null;

  // ---------- Біти у вигляді фішок ----------

  // split ставить проміжок після n-го біта, from підписує номер біта-джерела
  function chips(bits, { split = 0, from = null, small = false } = {}) {
    return `<div class="chips${small ? " chips-small" : ""}">` + [...bits].map((b, i) =>
      `${split && i === split ? '<span class="chip-gap"></span>' : ""}` +
      `<span class="chip c${b}"${from ? ` data-from="${from[i]}"` : ""}>${b}${from ? `<i>${from[i]}</i>` : ""}</span>`).join("") + "</div>";
  }

  // Один рядок схеми: назва функції, опис, біти, примітка праворуч
  function stage(tag, desc, bitsHtml, { side = "", kind = "" } = {}) {
    return `<div class="stage ${kind}">
      <div class="stage-label"><span class="stage-tag">${tag}</span><span class="stage-desc">${desc}</span></div>
      ${bitsHtml}
      <div class="stage-side">${side}</div>
    </div>`;
  }
  const arrow = (text = "") => `<div class="stage-arrow"><span>↓</span>${text ? `<em>${text}</em>` : ""}</div>`;

  // Таблиця заміни з підсвіченою клітинкою
  function sboxTable(name, box, row, col) {
    let html = `<table class="sbox"><tr><th>${name}</th>${[0, 1, 2, 3].map((c) => `<th class="${c === col ? "on" : ""}">${c}</th>`).join("")}</tr>`;
    box.forEach((r, i) => {
      html += `<tr><th class="${i === row ? "on" : ""}">${i}</th>${r.map((v, j) => {
        const cls = i === row && j === col ? "hit" : (i === row || j === col ? "line" : "");
        return `<td class="${cls}">${v}</td>`;
      }).join("")}</tr>`;
    });
    return html + "</table>";
  }

  // ---------- Розділи сторінки ----------

  // Десятковий запис як сума степенів двійки: 00010110 = 16 + 4 + 2
  function decimalSum(bits) {
    const parts = [...bits].map((b, i) => (b === "1" ? 2 ** (bits.length - 1 - i) : 0)).filter(Boolean);
    return parts.length ? parts.join(" + ") : "0";
  }

  const walk = { shown: 1, total: 0, steps: [] };

  function renderPipeline(r) {
    const dec = r.mode === "dec";
    $("sdes-flow-title").textContent = dec ? "Схема розшифрування крок за кроком" : "Схема шифрування крок за кроком";
    const key = (name) => `${name} = <code>${name === "K1" ? r.keys.k1 : r.keys.k2}</code>`;
    const half = (x) => [x.slice(0, 4), x.slice(4)];
    const roundText = (n, f, kn) =>
      `Раунд ${n} змінює ліву половину <code>${f.L}</code>. Для цього програма бере праву половину <code>${f.R}</code> і підключ ${kn} = <code>${f.subkey}</code> та обчислює F(R, ${kn}) = <code>${f.p4}</code>.
       Потім XOR: <code>${f.L}</code> ⊕ <code>${f.p4}</code> = <code>${f.newL}</code>. Права половина <code>${f.R}</code> лишається без змін.
       <button class="link-btn" data-open-round>Подивитися, як обчислено F</button>`;
    const [s1, s2] = half(r.round1.out);

    walk.steps = [
      {
        html: stage("Вхід", dec ? "Криптограма" : "Відкритий текст", chips(r.block)),
        text: `Програма бере ${dec ? "криптограму" : "відкритий текст"} <code>${r.block}</code>. Поки що це один блок із 8 біт. На ліву і праву половини його поділять лише після перестановки IP.`,
      },
      {
        html: stage("IP", "Початкова перестановка", chips(r.ip, { split: 4, from: S.IP })),
        text: `Перестановка IP змінює порядок усіх 8 біт разом, самі біти лишаються тими самими. Таблиця IP = ${S.IP.join(" ")} означає, що першим стає 2-й біт входу, другим стає 6-й біт і так далі. Тому біт з правого боку входу може опинитися ліворуч, і навпаки. Вийшло <code>${r.ip}</code>.
          Лише тепер програма ділить блок: L = <code>${r.ip.slice(0, 4)}</code>, R = <code>${r.ip.slice(4)}</code>. Риска на схемі показує цю межу.`,
      },
      {
        html: stage("FK", `Раунд 1 з підключем ${r.firstKeyName}`, chips(r.round1.out, { split: 4 }), { side: key(r.firstKeyName), kind: "stage-fk" }),
        text: roundText(1, r.round1, r.firstKeyName) + (dec ? `<br><span class="muted">Під час розшифрування перший раунд бере K2, бо при шифруванні K2 застосовували останнім.</span>` : ""),
      },
      {
        html: stage("SW", "Половини міняються місцями", chips(r.sw, { split: 4 })),
        text: `SW міняє половини місцями, тому <code>${s1} ${s2}</code> стає <code>${s2} ${s1}</code>. Без цього кроку другий раунд знову змінив би ту саму половину.`,
      },
      {
        html: stage("FK", `Раунд 2 з підключем ${r.secondKeyName}`, chips(r.round2.out, { split: 4 }), { side: key(r.secondKeyName), kind: "stage-fk" }),
        text: roundText(2, r.round2, r.secondKeyName),
      },
      {
        html: stage("IP⁻¹", "Обернена перестановка", chips(r.out, { from: S.IP_INV }), { kind: "stage-out", side: `= <b>${r.decimal}</b>` }),
        text: `Перестановка IP⁻¹ повертає біти на ті місця, де вони були до IP. Результат <code>${r.out}</code>.
          У десятковому записі це ${decimalSum(r.out)} = <b>${r.decimal}</b>.`,
      },
    ];
    walk.total = walk.steps.length;
    $("sdes-pipeline").innerHTML = walk.steps.map((st, i) =>
      `<div class="walk-step" data-i="${i}">${i ? arrow() : ""}${st.html}</div>`).join("");
    showWalk(walk.shown);
  }

  function showWalk(n) {
    walk.shown = Math.max(1, Math.min(n, walk.total));
    $("sdes-pipeline").querySelectorAll(".walk-step").forEach((el) => {
      const i = Number(el.dataset.i);
      el.hidden = i >= walk.shown;
      el.classList.toggle("current", i === walk.shown - 1 && walk.shown < walk.total);
    });
    $("walk-counter").textContent = `Крок ${walk.shown} з ${walk.total}`;
    $("walk-explain").innerHTML = `<span class="explain-n">${walk.shown}</span><div>${walk.steps[walk.shown - 1].text}</div>`;
    $("walk-next").disabled = walk.shown === walk.total;
  }

  // Картка з чотирма операціями на прикладах з поточного варіанта
  function renderOps(r) {
    const k = r.keys, f = r.round1, s0 = f.s0;
    $("sdes-ops").innerHTML = `
      <div class="op">
        <h3><span class="op-n">1</span>Перестановка</h3>
        <p>Біти міняються місцями за таблицею. Кількість одиниць і нулів не змінюється.</p>
        <div class="op-ex">${chips(r.block, { small: true })}<span class="op-arrow">IP →</span>${chips(r.ip, { small: true })}</div>
      </div>
      <div class="op">
        <h3><span class="op-n">2</span>Циклічний зсув</h3>
        <p>Усі біти зсуваються ліворуч на одну позицію, а перший біт переходить у кінець. Так з ключа утворюються підключі.</p>
        <div class="op-ex">${chips(k.left, { small: true })}<span class="op-arrow">LS-1 →</span>${chips(k.ls1L, { small: true })}</div>
      </div>
      <div class="op">
        <h3><span class="op-n">3</span>XOR, знак ⊕</h3>
        <p>Порівнює біти на однакових місцях. Однакові біти дають 0, різні дають 1. Так ключ змішується з даними.</p>
        <div class="xor-table"><span>0 ⊕ 0 = 0</span><span>0 ⊕ 1 = 1</span><span>1 ⊕ 0 = 1</span><span>1 ⊕ 1 = 0</span></div>
        <div class="op-ex op-col">${chips(f.ep, { small: true })}${chips(f.subkey, { small: true })}<span class="op-line"></span>${chips(f.xor, { small: true })}</div>
      </div>
      <div class="op">
        <h3><span class="op-n">4</span>Заміна через S-матрицю</h3>
        <p>Перетворює 4 біти на 2. Перший і останній біти задають номер рядка таблиці, два середні біти задають номер стовпця.</p>
        <div class="op-ex">${chips(s0.input, { small: true })}<span class="op-arrow">рядок ${s0.row}, стовпець ${s0.col} →</span>${chips(s0.out, { small: true })}</div>
      </div>`;
  }

  function renderKeys(k) {
    $("sdes-keyflow").innerHTML =
      stage("K", "Ключ", chips(k.key)) +
      arrow() +
      stage("P10", "Перестановка 10 біт", chips(k.p10, { split: 5, from: S.P10 })) +
      arrow() +
      stage("LS-1", "Зсув кожної половини на 1", chips(k.ls1L + k.ls1R, { split: 5 })) +
      arrow("P8") +
      stage("K1", "Перший підключ", chips(k.k1, { from: S.P8 }), { kind: "stage-out" }) +
      `<div class="stage-arrow stage-back"><span>↓</span><em>повертаємося до рядка LS-1</em></div>` +
      stage("LS-2", "Зсув кожної половини ще на 2", chips(k.ls2L + k.ls2R, { split: 5 })) +
      arrow("P8") +
      stage("K2", "Другий підключ", chips(k.k2, { from: S.P8 }), { kind: "stage-out" });

    $("sdes-subkeys").innerHTML = `
      <div class="part part-header"><h3>K1</h3><pre>${k.k1}</pre><p>P8 від LS-1</p></div>
      <div class="part part-payload"><h3>K2</h3><pre>${k.k2}</pre><p>P8 від LS-2</p></div>`;
  }

  function renderRound(el, n, f, keyName) {
    const sText = (name, s) => `<p class="sbox-text"><b>${name}</b> отримує <code>${s.input}</code>.
      Рядок: біти 1 і 4 = <code>${s.input[0]}${s.input[3]}</code> = ${s.row}.
      Стовпець: біти 2 і 3 = <code>${s.input[1]}${s.input[2]}</code> = ${s.col}.
      Результат ${s.value} = <code>${s.out}</code>.</p>`;

    el.innerHTML = `
      <div class="card-head">
        <h2>Раунд ${n}, підключ ${keyName}</h2>
        <p class="hint">FK(L, R) = (L ⊕ F(R, ${keyName}), R). Вхід <code>${f.input}</code>, тобто L = <code>${f.L}</code>, R = <code>${f.R}</code>. Права половина проходить раунд без змін.</p>
      </div>
      <div class="pipeline">
        ${stage("R", "Права половина", chips(f.R))}
        ${arrow()}
        ${stage("E/P", "Розширення з перестановкою", chips(f.ep, { split: 4, from: S.EP }))}
        ${stage("⊕", `Підключ ${keyName}`, chips(f.subkey, { split: 4 }), { kind: "stage-key" })}
        ${arrow()}
        ${stage("=", "Ліві 4 біти йдуть у S0, праві у S1", chips(f.xor, { split: 4 }))}
      </div>
      <div class="sboxes">
        <div>${sboxTable("S0", BOXES.S0, f.s0.row, f.s0.col)}${sText("S0", f.s0)}</div>
        <div>${sboxTable("S1", BOXES.S1, f.s1.row, f.s1.col)}${sText("S1", f.s1)}</div>
      </div>
      <div class="pipeline">
        ${stage("S0 ‖ S1", "Виходи модулів заміни", chips(f.s0.out + f.s1.out))}
        ${arrow()}
        ${stage("P4", `Результат F(R, ${keyName})`, chips(f.p4, { from: S.P4 }))}
        ${stage("⊕", "Ліва половина L", chips(f.L), { kind: "stage-key" })}
        ${arrow()}
        ${stage("L′", "Нова ліва половина", chips(f.newL))}
      </div>
      <div class="field round-result">
        <span>Вихід раунду: L′ і незмінна R</span>
        <output class="result">${f.newL} ${f.R}</output>
      </div>`;
  }

  function renderStats(r) {
    const dec = r.mode === "dec";
    const variant = VARIANTS.indexOf(r.block) + 1;
    const match = dec && variant && r.decimal === variant;
    $("sdes-stats").innerHTML = `
      <div class="stat in"><b>${r.decimal}</b><span>у десятковому записі</span></div>
      <div class="stat out"><b>${r.keys.k1}</b><span>підключ K1</span></div>
      <div class="stat out"><b>${r.keys.k2}</b><span>підключ K2</span></div>
      ${match ? `<p class="stat-note">Число ${r.decimal} збігається з номером варіанта, отже ключ і таблиці застосовано правильно.</p>` : ""}`;
  }

  function renderCheck(r) {
    const dec = r.mode === "dec";
    const back = S.run(r.out, r.keys.key, dec ? "enc" : "dec", BOXES).out;
    const ok = back === r.block;
    $("sdes-check").className = "answer " + (ok ? "ok" : "err");
    $("sdes-check").innerHTML = `<span class="status">${ok ? "Збігається" : "Не збігається"}</span>\n` +
      `${dec ? "Шифрування" : "Розшифрування"} ${r.out}\nключем ${r.keys.key}\nдає ${back}` +
      (ok ? ", тобто початковий блок." : `, а початковий блок ${r.block}.`);
  }

  function renderVariants(current) {
    $("sdes-variants").innerHTML =
      "<tr><th>Варіант</th><th>Криптограма</th><th>Відкритий текст</th><th>Число</th></tr>" +
      VARIANTS.map((c, i) => {
        const p = S.decrypt(c, KEY, BOXES);
        const cls = [i + 1 === MY_VARIANT ? "me" : "", c === current ? "current" : ""].join(" ");
        return `<tr class="${cls}" data-block="${c}"><td>${i + 1}</td><td>${c}</td><td>${p}</td><td>${parseInt(p, 2)}</td></tr>`;
      }).join("");
  }

  // ---------- Обчислення ----------

  function run(mode) {
    const block = $("sdes-block").value.trim();
    const key = $("sdes-key").value.trim();
    const errors = [];
    if (!S.isBits(block, 8)) errors.push("Блок має містити рівно 8 символів 0 або 1.");
    if (!S.isBits(key, 10)) errors.push("Ключ має містити рівно 10 символів 0 або 1.");
    $("sdes-error").hidden = !errors.length;
    $("sdes-error").textContent = errors.join(" ");
    if (errors.length) return;

    const r = S.run(block, key, mode, BOXES);
    last = r;
    $("sdes-output-label").textContent = mode === "dec" ? "Відкритий текст" : "Криптограма";
    $("sdes-output").textContent = `${r.out}  =  ${r.decimal}`;
    renderStats(r);
    renderOps(r);
    renderPipeline(r);
    renderKeys(r.keys);
    renderRound($("sdes-round1"), 1, r.round1, r.firstKeyName);
    renderRound($("sdes-round2"), 2, r.round2, r.secondKeyName);
    renderCheck(r);
    renderVariants(block);
    const idx = VARIANTS.indexOf(block);
    if (idx >= 0) $("sdes-variant").value = block;
  }

  // ---------- Події ----------
  $("sdes-variant").innerHTML = VARIANTS.map((c, i) =>
    `<option value="${c}"${i + 1 === MY_VARIANT ? " selected" : ""}>Варіант ${i + 1}${i + 1 === MY_VARIANT ? " (мій)" : ""}: ${c}</option>`).join("");
  $("sdes-variant").addEventListener("change", (e) => { $("sdes-block").value = e.target.value; walk.shown = 1; run("dec"); });
  $("sdes-dec").addEventListener("click", () => run("dec"));
  $("sdes-enc").addEventListener("click", () => run("enc"));
  $("sdes-swap").addEventListener("click", () => { if (last) $("sdes-block").value = last.out; });
  ["sdes-block", "sdes-key"].forEach((id) =>
    $(id).addEventListener("keydown", (e) => { if (e.key === "Enter") run("dec"); }));
  $("sdes-variants").addEventListener("click", (e) => {
    const row = e.target.closest("tr[data-block]");
    if (!row) return;
    $("sdes-block").value = row.dataset.block;
    $("sdes-key").value = KEY;
    run("dec");
    openTab("lab3", "sdes-main");
    window.scrollTo({ top: $("lab3").offsetTop, behavior: "smooth" });
  });

  // ---------- Покроковий режим ----------
  $("walk-next").addEventListener("click", () => showWalk(walk.shown + 1));
  $("walk-all").addEventListener("click", () => showWalk(walk.total));
  $("walk-reset").addEventListener("click", () => showWalk(1));
  $("sdes-pipeline").addEventListener("click", (e) => { if (e.target.closest("[data-open-round]")) openTab("lab3", "sdes-rounds-tab"); });
  $("walk-explain").addEventListener("click", (e) => { if (e.target.closest("[data-open-round]")) openTab("lab3", "sdes-rounds-tab"); });

  // ---------- Наведення на біт: підсвічує біт-джерело в попередньому рядку ----------
  function clearMarks() {
    document.querySelectorAll("#lab3 .chip.src, #lab3 .chip.dst").forEach((c) => c.classList.remove("src", "dst"));
  }
  $("lab3").addEventListener("mouseover", (e) => {
    const chip = e.target.closest(".pipeline .chip[data-from]");
    clearMarks();
    if (!chip) return;
    const pipeline = chip.closest(".pipeline");
    const stages = [...pipeline.querySelectorAll(".stage")];
    const prev = stages[stages.indexOf(chip.closest(".stage")) - 1];
    if (!prev) return;
    const source = prev.querySelectorAll(".chip")[Number(chip.dataset.from) - 1];
    if (!source) return;
    chip.classList.add("dst");
    source.classList.add("src");
  });
  $("lab3").addEventListener("mouseleave", clearMarks);

  run("dec");
})();
