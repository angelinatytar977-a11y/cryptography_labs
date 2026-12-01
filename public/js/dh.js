/* =========================================
   Протокол Діффі-Хеллмана: обчислення з BigInt.
   Файл працює і в браузері (window.DH), і в Node (require).
   ========================================= */
(function (root) {
  // Група 14 з RFC 3526: просте число довжиною 2048 біт, генератор 2
  const RFC3526_P = BigInt("0x" +
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74" +
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437" +
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05" +
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB" +
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718" +
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF");

  const PRESETS = {
    // числа з прикладу в методичці; секрети Меллорі вибрано довільно
    manual: { p: 331n, g: 204n, a: 46n, b: 56n, m1: 97n, m2: 150n },
    rfc: { p: RFC3526_P, g: 2n },
  };

  // Піднесення до степеня за модулем (метод «квадрат і множення»)
  function modPow(base, exp, mod) {
    let result = 1n;
    base %= mod;
    while (exp > 0n) {
      if (exp & 1n) result = (result * base) % mod;
      base = (base * base) % mod;
      exp >>= 1n;
    }
    return result;
  }

  const bitLength = (n) => n.toString(2).length;

  // Випадкове число з проміжку [2, p - 2]. randomBytes(n) повертає масив байтів.
  function randomSecret(p, randomBytes) {
    const bytes = Math.min(32, Math.ceil(bitLength(p) / 8) + 1); // секрет не довший за 256 біт
    const hex = [...randomBytes(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
    return (BigInt("0x" + hex) % (p - 3n)) + 2n;
  }

  // Тест Міллера-Рабіна з фіксованими основами (для перевірки власного p)
  function isProbablePrime(n) {
    if (n < 2n) return false;
    const small = [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n];
    for (const q of small) { if (n === q) return true; if (n % q === 0n) return false; }
    let d = n - 1n, s = 0;
    while (d % 2n === 0n) { d /= 2n; s++; }
    outer: for (const a of small) {
      let x = modPow(a, d, n);
      if (x === 1n || x === n - 1n) continue;
      for (let i = 1; i < s; i++) {
        x = (x * x) % n;
        if (x === n - 1n) continue outer;
      }
      return false;
    }
    return true;
  }

  // Звичайний обмін: кожен обчислює відкритий ключ і спільний секрет
  function exchange({ p, g, a, b }) {
    const A = modPow(g, a, p);
    const B = modPow(g, b, p);
    return { A, B, kAlice: modPow(B, a, p), kBob: modPow(A, b, p) };
  }

  // Атака MITM: Меллорі підміняє A на M1 (для Боба) і B на M2 (для Аліси)
  function mitm({ p, g, a, b, m1, m2 }) {
    const A = modPow(g, a, p);
    const B = modPow(g, b, p);
    const M1 = modPow(g, m1, p);
    const M2 = modPow(g, m2, p);
    return {
      A, B, M1, M2,
      kAlice: modPow(M2, a, p),          // Аліса думає, що M2 це B
      kBob: modPow(M1, b, p),            // Боб думає, що M1 це A
      kMalloryAlice: modPow(A, m2, p),   // Меллорі отримує ключ Аліси
      kMalloryBob: modPow(B, m1, p),     // і ключ Боба
    };
  }

  // Число у вигляді байтів (big-endian) для хешування
  function toBytes(n) {
    let hex = n.toString(16);
    if (hex.length % 2) hex = "0" + hex;
    return Uint8Array.from(hex.match(/../g).map((h) => parseInt(h, 16)));
  }

  // Коротке подання довгого числа: перші і останні цифри
  function short(n, keep = 12) {
    const s = n.toString();
    return s.length <= keep * 2 + 6 ? s : `${s.slice(0, keep)}…${s.slice(-keep)}`;
  }

  const api = { RFC3526_P, PRESETS, modPow, bitLength, randomSecret, isProbablePrime, exchange, mitm, toBytes, short };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.DH = api;
})(typeof window !== "undefined" ? window : globalThis);
