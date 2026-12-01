/* =========================================
   S-DES (спрощений DES): генерація підключів, шифрування і розшифрування.
   Кожна функція повертає не лише результат, а й проміжні значення,
   щоб сторінка могла показати їх у таблицях.
   Файл працює і в браузері (window.SDES), і в Node (require).
   ========================================= */
(function (root) {
  // Таблиці з методички. Числа означають номер біта вхідних даних (з 1).
  const P10 = [3, 5, 2, 7, 4, 10, 1, 9, 8, 6];
  const P8 = [6, 3, 7, 4, 8, 5, 10, 9];
  const IP = [2, 6, 3, 1, 4, 8, 5, 7];
  const IP_INV = [4, 1, 3, 5, 7, 2, 8, 6];
  const EP = [4, 1, 2, 3, 2, 3, 4, 1];
  const P4 = [2, 4, 3, 1];

  // S-матриці з методички
  const SBOX_MANUAL = {
    S0: [[1, 0, 3, 2], [3, 2, 1, 0], [0, 2, 1, 3], [3, 1, 3, 1]],
    S1: [[1, 1, 2, 3], [2, 0, 1, 3], [3, 0, 1, 0], [2, 1, 0, 3]],
  };
  // Класичні S-матриці з підручника В. Столлінгса (відрізняються у двох клітинках)
  const SBOX_CLASSIC = {
    S0: [[1, 0, 3, 2], [3, 2, 1, 0], [0, 2, 1, 3], [3, 1, 3, 2]],
    S1: [[0, 1, 2, 3], [2, 0, 1, 3], [3, 0, 1, 0], [2, 1, 0, 3]],
  };

  // ---------- Робота з бітовими рядками ----------
  const permute = (bits, table) => table.map((i) => bits[i - 1]).join("");
  const xor = (a, b) => [...a].map((bit, i) => (bit === b[i] ? "0" : "1")).join("");
  const shiftLeft = (bits, n) => bits.slice(n) + bits.slice(0, n);
  const toBits = (num, len) => num.toString(2).padStart(len, "0");
  const isBits = (s, len) => new RegExp(`^[01]{${len}}$`).test(s);

  // ---------- Генерація підключів K1 і K2 ----------
  function keySchedule(key) {
    const p10 = permute(key, P10);
    const left = p10.slice(0, 5);
    const right = p10.slice(5);
    const ls1L = shiftLeft(left, 1);
    const ls1R = shiftLeft(right, 1);
    const k1 = permute(ls1L + ls1R, P8);
    // від LS-1 ще зсув на дві позиції
    const ls2L = shiftLeft(ls1L, 2);
    const ls2R = shiftLeft(ls1R, 2);
    const k2 = permute(ls2L + ls2R, P8);
    return { key, p10, left, right, ls1L, ls1R, k1, ls2L, ls2R, k2 };
  }

  // Модуль заміни: біти 1 і 4 дають рядок, біти 2 і 3 дають стовпець
  function sbox(box, bits) {
    const row = parseInt(bits[0] + bits[3], 2);
    const col = parseInt(bits[1] + bits[2], 2);
    const value = box[row][col];
    return { input: bits, row, col, value, out: toBits(value, 2) };
  }

  // ---------- Раундова функція FK(L, R) = (L ⊕ F(R, K), R) ----------
  function fk(block, subkey, boxes) {
    const L = block.slice(0, 4);
    const R = block.slice(4);
    const ep = permute(R, EP);
    const x = xor(ep, subkey);
    const s0 = sbox(boxes.S0, x.slice(0, 4));
    const s1 = sbox(boxes.S1, x.slice(4));
    const p4 = permute(s0.out + s1.out, P4);
    const newL = xor(L, p4);
    return { input: block, L, R, subkey, ep, xor: x, s0, s1, p4, newL, out: newL + R };
  }

  /**
   * Шифрування (mode = "enc") або розшифрування (mode = "dec") 8-бітного блока.
   * Розшифрування повторює ту саму схему, лише підключі йдуть у порядку K2, K1.
   */
  function run(block, key, mode = "enc", boxes = SBOX_MANUAL) {
    const keys = keySchedule(key);
    const [first, second] = mode === "enc" ? [keys.k1, keys.k2] : [keys.k2, keys.k1];
    const ip = permute(block, IP);
    const round1 = fk(ip, first, boxes);
    const sw = round1.out.slice(4) + round1.out.slice(0, 4);
    const round2 = fk(sw, second, boxes);
    const out = permute(round2.out, IP_INV);
    return {
      mode, block, keys, ip, round1, sw, round2, out,
      firstKeyName: mode === "enc" ? "K1" : "K2",
      secondKeyName: mode === "enc" ? "K2" : "K1",
      decimal: parseInt(out, 2),
    };
  }

  const api = {
    P10, P8, IP, IP_INV, EP, P4, SBOX_MANUAL, SBOX_CLASSIC,
    permute, xor, shiftLeft, toBits, isBits, keySchedule, sbox, fk, run,
    encrypt: (block, key, boxes) => run(block, key, "enc", boxes).out,
    decrypt: (block, key, boxes) => run(block, key, "dec", boxes).out,
  };

  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.SDES = api;
})(typeof window !== "undefined" ? window : globalThis);
