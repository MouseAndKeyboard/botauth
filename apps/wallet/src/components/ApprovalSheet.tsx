import { useEffect, useMemo, useState } from 'react';
import { motion } from 'motion/react';
import type { Solicitation } from '../api';
import { approve, decline } from '../api';
import { BlockView, unrenderableCritical } from '../blocks';
import { HoldButton } from './HoldButton';
import { BadgeCheck, Check, X } from '../icons';

export function ApprovalSheet({ sol, onResolved }: { sol: Solicitation; onResolved: (o: 'approved' | 'declined' | 'expired') => void }) {
  const isTxn = sol.risk === 'transaction';
  const [phase, setPhase] = useState<'review' | 'working' | 'approved' | 'declined'>('review');
  const [error, setError] = useState<string | null>(null);
  const blocked = unrenderableCritical(sol.blocks);

  const total = useMemo(() => new Date(sol.expires_at).getTime() - new Date(sol.created_at).getTime(), [sol]);
  const [remaining, setRemaining] = useState(() => new Date(sol.expires_at).getTime() - Date.now());
  useEffect(() => {
    const id = setInterval(() => {
      const r = new Date(sol.expires_at).getTime() - Date.now();
      setRemaining(r);
      if (r <= 0 && phase === 'review') { clearInterval(id); onResolved('expired'); }
    }, 250);
    return () => clearInterval(id);
  }, [sol, phase, onResolved]);

  async function doApprove() {
    setError(null); setPhase('working');
    try {
      const res = await approve(sol);
      if (res.ok) { setPhase('approved'); setTimeout(() => onResolved('approved'), 1200); }
      else { setError('Something went wrong. Try again.'); setPhase('review'); }
    } catch { setError('Approval failed on this device.'); setPhase('review'); }
  }
  async function doDecline() {
    setPhase('working'); await decline(sol).catch(() => {});
    setPhase('declined'); setTimeout(() => onResolved('declined'), 800);
  }

  const secs = Math.max(0, Math.ceil(remaining / 1000));
  const pct = Math.max(0, Math.min(100, (remaining / total) * 100));

  if (phase === 'approved' || phase === 'declined') {
    const ok = phase === 'approved';
    return (
      <motion.div className="splash" initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ duration: 0.18 }}>
        <motion.div className="splash-card" initial={{ scale: 0.94, opacity: 0 }} animate={{ scale: 1, opacity: 1 }} transition={{ duration: 0.28, ease: [0.22, 1, 0.36, 1] }}>
          <div className={`splash-mark ${ok ? 'ok' : 'no'}`}>{ok ? <Check size={30} /> : <X size={28} />}</div>
          <h3>{ok ? (isTxn ? 'Authorized' : 'Approved') : 'Declined'}</h3>
          <p>{ok ? 'Your assistant can continue, only with what you allowed.' : 'Nothing was shared or changed.'}</p>
        </motion.div>
      </motion.div>
    );
  }

  return (
    <>
      <motion.div className="backdrop" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.2 }} />
      <motion.div className="sheet" initial={{ y: '100%' }} animate={{ y: 0 }} exit={{ y: '100%' }} transition={{ type: 'spring', stiffness: 320, damping: 36 }}>
        <div className="grabber" />
        <div className="sheet-scroll">
          <div className="req-who">
            <div className="who-name">{sol.client.name}{sol.client.verified && <span className="who-verified" title="Registered developer"><BadgeCheck size={17} /></span>}</div>
            <div className="who-sub">{isTxn ? 'wants to authorize on your behalf' : 'is asking to act on your behalf'}{sol.service.provider ? ` · via ${sol.service.provider}` : ''}</div>
          </div>

          {sol.blocks.map((b) => <BlockView key={b.id} block={b} />)}

          <div className={`expiry ${pct < 25 ? 'low' : ''}`}>
            <div className="expiry-line"><span>{isTxn ? 'Single use' : 'Expires'} · {secs}s left</span><span>silence means no</span></div>
            <div className="expiry-track"><div className="expiry-fill" style={{ width: `${pct}%` }} /></div>
          </div>
        </div>

        <div className="sheet-actions">
          {error && <div className="err">{error}</div>}
          {blocked ? (
            <div className="blocked-note">This request can't be safely displayed on this device. Decline it.</div>
          ) : isTxn ? (
            <HoldButton label="Hold to authorize" holdingLabel="Keep holding…" durationMs={1500} onComplete={doApprove} />
          ) : (
            <button className="btn-primary" disabled={phase === 'working'} onClick={doApprove}>{phase === 'working' ? 'Approving…' : 'Approve'}</button>
          )}
          <button className="btn-ghost" onClick={doDecline} disabled={phase === 'working'}>Not now</button>
        </div>
      </motion.div>
    </>
  );
}
