import { useCallback, useEffect, useRef, useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import { readPairingFromUrl, isPaired, ensureCredential, getState, listSolicitations, revokeGrant, pauseClient, type WalletState, type Solicitation } from './api';
import { ApprovalSheet } from './components/ApprovalSheet';
import { ShieldCheck, Lock, Activity, Bot, Pause, ChevronRight, ChevronLeft } from './icons';

readPairingFromUrl();
type View = 'home' | 'permissions' | 'activity' | 'agents';

export function App() {
  const [paired] = useState(isPaired());
  const [state, setState] = useState<WalletState | null>(null);
  const [active, setActive] = useState<Solicitation | null>(null);
  const [view, setView] = useState<View>('home');
  const [toast, setToast] = useState<string | null>(null);
  const timer = useRef<number | null>(null);

  const showToast = (t: string) => { setToast(t); setTimeout(() => setToast(null), 2200); };

  const poll = useCallback(async () => {
    try {
      const [s, sols] = await Promise.all([getState(), listSolicitations()]);
      setState(s);
      setActive((cur) => cur ?? sols[0] ?? null);
    } catch { /* broker down or unpaired */ }
  }, []);

  useEffect(() => {
    if (!paired) return;
    let stopped = false;
    (async () => { try { await ensureCredential(); } catch { /* */ } if (!stopped) { poll(); timer.current = window.setInterval(poll, 1000); } })();
    return () => { stopped = true; if (timer.current) clearInterval(timer.current); };
  }, [paired, poll]);

  if (!paired) {
    return (
      <Stage>
        <div className="pairing">
          <span className="ob-mark"><ShieldCheck size={28} /></span>
          <h1 className="ob-title">Pair this device</h1>
          <p className="ob-lead">Run <code>pnpm demo</code> and open the pairing link it prints. Your assistant's approvals will land here, and you approve them with this device.</p>
        </div>
      </Stage>
    );
  }

  const grants = state?.grants ?? [];
  const activity = state?.activity ?? [];
  const agents = state?.clients ?? [];
  const anyLive = agents.some((a) => !a.paused);

  async function pauseAll() {
    await Promise.all(agents.filter((a) => !a.paused).map((a) => pauseClient(a.id)));
    showToast('All agents paused'); poll();
  }

  return (
    <Stage>
      {view === 'home' && (
        <div className="app">
          <div className="topbar">
            <div className="wordmark"><span className="dot"><ShieldCheck size={14} /></span><span>botauth<small>{state?.decider.name ?? 'Wallet'}</small></span></div>
            {agents.length > 0 && anyLive && <button className="killswitch" onClick={pauseAll}><Pause size={13} /> Pause all</button>}
          </div>
          <div className="home">
            <div className="idle">
              <span className="idle-mark"><ShieldCheck size={30} /></span>
              <div className="idle-title">Nothing needs you</div>
              <div className="idle-sub">Your assistants can't touch anything until you approve it here.</div>
            </div>
            <div className="home-nav">
              <button className="navrow" onClick={() => setView('permissions')}><span className="n-ic"><Lock size={19} /></span><span className="n-label">Permissions you've given</span><span className="n-count">{grants.length}</span><span className="n-chev"><ChevronRight size={18} /></span></button>
              <button className="navrow" onClick={() => setView('agents')}><span className="n-ic"><Bot size={19} /></span><span className="n-label">Assistants</span><span className="n-count">{agents.length}</span><span className="n-chev"><ChevronRight size={18} /></span></button>
              <button className="navrow" onClick={() => setView('activity')}><span className="n-ic"><Activity size={19} /></span><span className="n-label">Activity</span><span className="n-count">{activity.length}</span><span className="n-chev"><ChevronRight size={18} /></span></button>
            </div>
          </div>
        </div>
      )}

      {view === 'permissions' && (
        <SubView title="Permissions you've given" onBack={() => setView('home')}>
          {grants.length ? grants.map((g) => (
            <div className="grant-row" key={g.id}>
              <div className="g-purpose">{g.actions.map((a) => a.title).join(', ')}</div>
              <div className="g-meta">{g.client} · {g.provider} · used {g.calls}×</div>
              <button className="g-revoke" onClick={() => revokeGrant(g.id).then(poll)}>Revoke access</button>
            </div>
          )) : <div className="empty">No standing permissions. Every action is approved one at a time.</div>}
        </SubView>
      )}

      {view === 'agents' && (
        <SubView title="Assistants" onBack={() => setView('home')}>
          {agents.length ? agents.map((a) => (
            <div className="grant-row" key={a.id}>
              <div className="g-purpose">{a.name}{a.verified && <span className="g-tag" style={{ marginLeft: 8 }}>verified</span>}</div>
              <div className="g-meta">{a.paused ? 'Paused — cannot act' : 'Active'}</div>
              {!a.paused && <button className="g-revoke" onClick={() => pauseClient(a.id).then(poll)}>Pause this assistant</button>}
            </div>
          )) : <div className="empty">No assistants yet.</div>}
        </SubView>
      )}

      {view === 'activity' && (
        <SubView title="Activity" onBack={() => setView('home')}>
          {activity.length ? activityItems(activity).map((it, i) => (
            <div className="act-row" key={i}><span className={`act-dot ${it.tone}`} /><div className="act-body"><div className="act-title">{it.title}</div><div className="act-meta">{it.meta}</div></div></div>
          )) : <div className="empty">Nothing yet.</div>}
        </SubView>
      )}

      <AnimatePresence>
        {active && (
          <ApprovalSheet key={active.id} sol={active} onResolved={(o) => {
            setActive(null); poll();
            if (o === 'approved') showToast('Approved');
            if (o === 'declined') showToast('Declined — nothing changed');
            if (o === 'expired') showToast('Request expired');
          }} />
        )}
      </AnimatePresence>

      <AnimatePresence>
        {toast && <motion.div className="toast" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: 8 }} transition={{ duration: 0.2 }}>{toast}</motion.div>}
      </AnimatePresence>
    </Stage>
  );
}

function activityItems(activity: WalletState['activity']) {
  const out: { title: string; meta: string; tone: string }[] = [];
  for (const e of activity) {
    const t = e.type.replace('urn:az:evt:core/', '');
    const when = relTime(e.at);
    if (t === 'proposal.decided') {
      const o = String((e.data as any).outcome ?? '');
      if (o === 'expired') continue;
      out.push({ title: o === 'denied' ? 'You declined a request' : o === 'partial' ? 'You approved part of a request' : 'You approved a request', meta: when, tone: o === 'denied' ? 'denied' : 'approved' });
    } else if (t === 'action.executed') out.push({ title: 'An assistant acted for you', meta: when, tone: 'allowed' });
    else if (t === 'action.blocked') out.push({ title: 'Blocked an unauthorized action', meta: when, tone: 'denied' });
    else if (t === 'grant.revoked') out.push({ title: 'You revoked access', meta: when, tone: 'revoked' });
    else if (t === 'client.paused') out.push({ title: 'You paused an assistant', meta: when, tone: 'revoked' });
  }
  return out.slice(0, 40);
}
function relTime(ms: number): string {
  const s = Math.max(0, Math.floor((Date.now() - ms) / 1000));
  if (s < 8) return 'now'; if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60); if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60); if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

function SubView({ title, onBack, children }: { title: string; onBack: () => void; children: React.ReactNode }) {
  return (
    <motion.div className="subview" initial={{ opacity: 0, x: 16 }} animate={{ opacity: 1, x: 0 }} transition={{ duration: 0.22, ease: [0.22, 1, 0.36, 1] }}>
      <div className="subhead"><button className="back" onClick={onBack}><ChevronLeft size={22} /></button><h2>{title}</h2></div>
      <div className="scroll">{children}</div>
    </motion.div>
  );
}

const framed = new URLSearchParams(location.search).get('frame') === '1';
function Stage({ children }: { children: React.ReactNode }) {
  return <div className={`stage ${framed ? 'framed' : ''}`}><div className="device">{children}</div></div>;
}
