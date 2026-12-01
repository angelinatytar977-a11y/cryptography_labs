/* =========================================
   Перемикання між лабораторними роботами.
   Адреса #lab1…#lab4 зберігає вибір, тому посилання
   «Повернутися на головну» відкриває потрібну лабораторну.
   ========================================= */

function showLab(id) {
  if (!["lab1", "lab2", "lab3", "lab4"].includes(id)) id = "lab1";

  document.querySelectorAll(".lab").forEach((section) => {
    section.hidden = section.id !== id;
  });
  document.querySelectorAll(".lab-link").forEach((link) => {
    const active = link.dataset.lab === id;
    link.classList.toggle("active", active);
    if (active) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
}

window.addEventListener("hashchange", () => showLab(location.hash.slice(1)));
showLab(location.hash.slice(1));

// Вкладки всередині №3 і №4 (у №1 свій обробник у lab1.js)
["lab3", "lab4"].forEach((labId) => {
  const lab = document.getElementById(labId);
  lab.querySelectorAll(".tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      lab.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
      lab.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
      tab.classList.add("active");
      document.getElementById(tab.dataset.tab).classList.add("active");
    });
  });
});

// Відкриває потрібну вкладку з коду іншої лабораторної
function openTab(labId, tabId) {
  document.querySelector(`#${labId} .tab[data-tab="${tabId}"]`).click();
}
