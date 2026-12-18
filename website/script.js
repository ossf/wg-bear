/* BEAR Working Group · small, dependency-free enhancements */
(() => {
  const header = document.querySelector('.site-header');

  if (header) {
    const onScroll = () => header.classList.toggle('is-scrolled', window.scrollY > 8);
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
  }

  /* Highlight the section currently in view in the primary nav */
  const links = Array.from(document.querySelectorAll('.nav-links a'));
  const sections = links
    .map((link) => document.querySelector(link.getAttribute('href')))
    .filter(Boolean);

  if ('IntersectionObserver' in window && sections.length) {
    const navObserver = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        if (!entry.isIntersecting) return;
        const id = '#' + entry.target.id;
        links.forEach((link) => {
          link.classList.toggle('is-active', link.getAttribute('href') === id);
        });
      });
    }, { rootMargin: '-45% 0px -50% 0px', threshold: 0 });

    sections.forEach((section) => navObserver.observe(section));
  }

  /* Seamless value marquee: repeat the group until half the track covers the viewport */
  const prefersReduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const marquee = document.querySelector('[data-marquee]');

  if (marquee && !prefersReduced) {
    const group = marquee.querySelector('.marquee-group');
    const band = marquee.closest('.marquee');

    if (group && band) {
      const fillMarquee = () => {
        let guard = 0;
        while (marquee.scrollWidth < band.clientWidth * 2 && guard++ < 24) {
          marquee.appendChild(group.cloneNode(true));
          marquee.appendChild(group.cloneNode(true));
        }
        const seconds = (marquee.scrollWidth / 2 / 55).toFixed(1);
        marquee.style.animationDuration = seconds + 's';
      };

      marquee.appendChild(group.cloneNode(true));
      fillMarquee();
      marquee.classList.add('is-running');
      window.addEventListener('resize', fillMarquee, { passive: true });
      if (document.fonts && document.fonts.ready) document.fonts.ready.then(fillMarquee);
    }
  }

  /* Gentle reveal on scroll, skipped when the reader prefers less motion */
  if (prefersReduced || !('IntersectionObserver' in window)) return;

  const targets = document.querySelectorAll(
    '.section-head, .pillar, .work-card, .timeline-item, .person, .join-card, .mission-panel, .vision-panel, .fact, .join-footer'
  );

  targets.forEach((el) => el.classList.add('reveal'));

  const revealObserver = new IntersectionObserver((entries) => {
    entries.forEach((entry) => {
      if (!entry.isIntersecting) return;
      entry.target.classList.add('is-visible');
      revealObserver.unobserve(entry.target);
    });
  }, { threshold: 0.12, rootMargin: '0px 0px -40px 0px' });

  targets.forEach((el) => revealObserver.observe(el));
})();
