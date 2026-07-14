import { useRef, useState, useCallback } from 'react';

/** Hold-to-confirm for transaction-tier approvals — a deliberate gesture, not a reflex tap. */
export function HoldButton({ label, holdingLabel, durationMs = 1500, onComplete }: { label: string; holdingLabel: string; durationMs?: number; onComplete: () => void }) {
  const [progress, setProgress] = useState(0);
  const [holding, setHolding] = useState(false);
  const raf = useRef<number | null>(null);
  const start = useRef(0);
  const done = useRef(false);

  const stop = useCallback(() => {
    if (raf.current) cancelAnimationFrame(raf.current);
    raf.current = null; setHolding(false);
    if (!done.current) setProgress(0);
  }, []);

  const tick = useCallback(() => {
    const p = Math.min(1, (performance.now() - start.current) / durationMs);
    setProgress(p);
    if (p >= 1) { done.current = true; setHolding(false); navigator.vibrate?.(30); onComplete(); return; }
    raf.current = requestAnimationFrame(tick);
  }, [durationMs, onComplete]);

  const begin = useCallback((e: React.PointerEvent) => {
    e.preventDefault(); if (done.current) return;
    (e.target as HTMLElement).setPointerCapture?.(e.pointerId);
    setHolding(true); start.current = performance.now(); raf.current = requestAnimationFrame(tick);
  }, [tick]);

  return (
    <button className={`hold ${progress > 0.5 || done.current ? 'armed' : ''}`} onPointerDown={begin} onPointerUp={stop} onPointerLeave={stop} onPointerCancel={stop}>
      <span className="fill" style={{ width: `${progress * 100}%` }} />
      <span className="lbl">{progress >= 1 ? 'Confirmed' : holding ? holdingLabel : label}</span>
    </button>
  );
}
