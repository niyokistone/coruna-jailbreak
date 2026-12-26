(() => {
  "use strict";

  const root = document.documentElement;
  root.classList.add("js");

  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // Header gets a solid edge once the hero leaves the top of the viewport.
  const header = document.querySelector(".site-header");
  const hero = document.querySelector(".hero");
  if (header && hero && "IntersectionObserver" in window) {
    const headerObserver = new IntersectionObserver(
      ([entry]) => header.classList.toggle("is-scrolled", !entry.isIntersecting),
      { rootMargin: "-70px 0px 0px 0px", threshold: 0 }
    );
    headerObserver.observe(hero);
  }

  // Mobile navigation.
  const menuButton = document.querySelector(".menu-toggle");
  const navigation = document.getElementById("site-nav");
  const closeMenu = () => {
    if (!menuButton || !navigation) return;
    menuButton.setAttribute("aria-expanded", "false");
    navigation.classList.remove("is-open");
  };
  if (menuButton && navigation) {
    menuButton.addEventListener("click", () => {
      const open = menuButton.getAttribute("aria-expanded") === "true";
      menuButton.setAttribute("aria-expanded", String(!open));
      navigation.classList.toggle("is-open", !open);
    });
    navigation.querySelectorAll("a").forEach((link) => link.addEventListener("click", closeMenu));
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && navigation.classList.contains("is-open")) {
        closeMenu();
        menuButton.focus();
      }
    });
  }

  // Reveal content as it enters the viewport. No scroll listeners needed.
  const revealItems = [...document.querySelectorAll(".reveal")];
  if (reducedMotion || !("IntersectionObserver" in window)) {
    revealItems.forEach((item) => item.classList.add("is-visible"));
  } else {
    const revealObserver = new IntersectionObserver(
      (entries, observer) => {
        entries.forEach((entry) => {
          if (!entry.isIntersecting) return;
          entry.target.classList.add("is-visible");
          observer.unobserve(entry.target);
        });
      },
      { threshold: 0.12, rootMargin: "0px 0px -7% 0px" }
    );
    revealItems.forEach((item) => revealObserver.observe(item));
  }

  // Highlight the section currently being read.
  const navLinks = [...document.querySelectorAll(".site-nav a[href^='#']")];
  const sections = navLinks
    .map((link) => document.querySelector(link.getAttribute("href")))
    .filter(Boolean);
  if (sections.length && "IntersectionObserver" in window) {
    const setActive = (id) => {
      navLinks.forEach((link) => link.classList.toggle("is-active", link.getAttribute("href") === `#${id}`));
    };
    const sectionObserver = new IntersectionObserver(
      (entries) => {
        const visible = entries.filter((entry) => entry.isIntersecting);
        if (visible.length) setActive(visible[0].target.id);
      },
      { rootMargin: "-32% 0px -55% 0px", threshold: 0 }
    );
    sections.forEach((section) => sectionObserver.observe(section));
  }

  // Evidence console tabs with keyboard support.
  const tabs = [...document.querySelectorAll("[role='tab']")];
  const panels = tabs.map((tab) => document.getElementById(tab.getAttribute("aria-controls")));
  const copyButton = document.getElementById("copy-evidence");

  function resetCopyButton() {
    if (!copyButton) return;
    copyButton.dataset.state = "idle";
    copyButton.textContent = "复制当前证据";
  }

  function selectTab(index, moveFocus = false) {
    tabs.forEach((tab, i) => {
      const active = i === index;
      tab.setAttribute("aria-selected", String(active));
      tab.tabIndex = active ? 0 : -1;
      if (panels[i]) panels[i].hidden = !active;
    });
    resetCopyButton();
    if (moveFocus && tabs[index]) tabs[index].focus();
  }

  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => selectTab(index));
    tab.addEventListener("keydown", (event) => {
      let next = index;
      if (event.key === "ArrowRight") next = (index + 1) % tabs.length;
      else if (event.key === "ArrowLeft") next = (index - 1 + tabs.length) % tabs.length;
      else if (event.key === "Home") next = 0;
      else if (event.key === "End") next = tabs.length - 1;
      else return;
      event.preventDefault();
      selectTab(next, true);
    });
  });

  async function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return;
    }
    const fallback = document.createElement("textarea");
    fallback.value = text;
    fallback.setAttribute("readonly", "");
    fallback.style.position = "fixed";
    fallback.style.opacity = "0";
    document.body.appendChild(fallback);
    fallback.select();
    const ok = document.execCommand("copy");
    fallback.remove();
    if (!ok) throw new Error("copy command rejected");
  }

  if (copyButton && tabs.length) {
    let resetTimer = 0;
    copyButton.addEventListener("click", async () => {
      const selected = tabs.findIndex((tab) => tab.getAttribute("aria-selected") === "true");
      const panel = panels[selected] || panels[0];
      if (!panel) return;
      window.clearTimeout(resetTimer);
      try {
        await copyText(panel.innerText.trim());
        copyButton.dataset.state = "done";
        copyButton.textContent = "已复制";
      } catch (_) {
        copyButton.dataset.state = "error";
        copyButton.textContent = "复制失败，请手动选择";
      }
      resetTimer = window.setTimeout(resetCopyButton, 1800);
    });
  }
})();
