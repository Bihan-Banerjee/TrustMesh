import { useEffect, useRef } from "react";

// A custom cursor matching the site's cyan/indigo vibe: a precise center dot plus
// an outer ring that lags slightly for a smooth feel and grows over interactive
// elements. Fine-pointer only; touch devices keep their native behavior.
const INTERACTIVE =
  "a, button, input, select, textarea, [role='button'], [role='tab'], .navitem, .subtab, .tab, .copy, summary, label";

export function CustomCursor() {
  const dotRef = useRef<HTMLDivElement>(null);
  const ringRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const fine = window.matchMedia?.("(pointer: fine)").matches;
    if (!fine) return;
    const reduce = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

    const dot = dotRef.current;
    const ring = ringRef.current;
    if (!dot || !ring) return;

    document.documentElement.classList.add("custom-cursor-on");

    let mx = window.innerWidth / 2;
    let my = window.innerHeight / 2;
    let rx = mx;
    let ry = my;
    let raf = 0;

    const place = (el: HTMLElement, x: number, y: number) => {
      el.style.transform = `translate(${x}px, ${y}px) translate(-50%, -50%)`;
    };

    const onMove = (e: MouseEvent) => {
      mx = e.clientX;
      my = e.clientY;
      place(dot, mx, my);
      if (reduce) place(ring, mx, my);
      ring.style.opacity = "1";
      dot.style.opacity = "1";
    };
    const onLeave = () => {
      ring.style.opacity = "0";
      dot.style.opacity = "0";
    };
    const onOver = (e: MouseEvent) => {
      const target = e.target as HTMLElement | null;
      ring.classList.toggle("hovering", !!target?.closest(INTERACTIVE));
    };
    const onDown = () => ring.classList.add("pressing");
    const onUp = () => ring.classList.remove("pressing");

    const tick = () => {
      rx += (mx - rx) * 0.18;
      ry += (my - ry) * 0.18;
      place(ring, rx, ry);
      raf = requestAnimationFrame(tick);
    };

    window.addEventListener("mousemove", onMove, { passive: true });
    window.addEventListener("mouseover", onOver, { passive: true });
    window.addEventListener("mousedown", onDown);
    window.addEventListener("mouseup", onUp);
    document.addEventListener("mouseleave", onLeave);
    if (!reduce) raf = requestAnimationFrame(tick);
    else place(ring, mx, my);

    return () => {
      cancelAnimationFrame(raf);
      document.documentElement.classList.remove("custom-cursor-on");
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseover", onOver);
      window.removeEventListener("mousedown", onDown);
      window.removeEventListener("mouseup", onUp);
      document.removeEventListener("mouseleave", onLeave);
    };
  }, []);

  return (
    <>
      <div ref={dotRef} className="cursor-dot" aria-hidden="true" />
      <div ref={ringRef} className="cursor-ring" aria-hidden="true" />
    </>
  );
}
