// Animates the home page sections as they scroll into view. Content is only
// hidden from here, so without JavaScript or motion everything stays visible.
(function () {
  "use strict";
  if (!("IntersectionObserver" in window) || matchMedia("(prefers-reduced-motion: reduce)").matches) return;

  // [selector, movement, delay between siblings in ms]
  const groups = [
    [".uses > h2, .uses-lead", "rise", 90],
    [".uses-list li", "rise", 90],
    [".story:not(.story--flip) .story-text > *", "from-left", 90],
    [".story--flip .story-text > *", "from-right", 90],
    [".story li", "rise", 110],
    [".demo--ports", "pop", 0],
    [".demo--report > div", "rise", 160],
    [".compare > h2", "rise", 0],
    [".compare tr", "fade", 140],
    [".faq > h2, .faq details", "rise", 80],
    [".closing > *", "pop", 120],
  ];

  const observer = new IntersectionObserver((entries) => {
    for (const { isIntersecting, target } of entries) {
      if (!isIntersecting) continue;
      target.classList.add("in");
      observer.unobserve(target);
    }
  }, { rootMargin: "0px 0px -12% 0px" });

  for (const [selector, move, step] of groups) {
    const seen = new Map(); // position of each element among its siblings
    document.querySelectorAll(selector).forEach((el) => {
      const n = seen.get(el.parentNode) || 0;
      seen.set(el.parentNode, n + 1);
      if (el.getBoundingClientRect().top < innerHeight) return; // already on screen
      el.classList.add("reveal", `reveal--${move}`);
      el.style.setProperty("--delay", `${n * step}ms`);
      observer.observe(el);
    });
  }
})();
