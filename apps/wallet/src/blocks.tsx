import type { Block } from './api';
import { Alert } from './icons';

// Renderers for the broker-composed display blocks. The agent authors NONE of these except the
// quarantined agent-note. Unknown CRITICAL blocks fail loud: the sheet cannot be approved (invariant #2).
const KNOWN = new Set(['core/amount', 'core/action-list', 'core/agent-note', 'core/key-value', 'core/text', 'core/risk-note']);

export function unrenderableCritical(blocks: Block[]): boolean {
  return blocks.some((b) => b.critical && !KNOWN.has(b.type));
}

export function BlockView({ block }: { block: Block }) {
  const b = block.body as Record<string, any>;
  switch (block.type) {
    case 'core/amount': {
      const amt = b.amount as { currency: string; amount: string } | undefined;
      return (
        <div className="b-amount">
          <div className="b-lead">You're about to authorize</div>
          <div className="amount">{amt ? <><span className="cur">{amt.currency === 'AUD' ? '$' : amt.currency + ' '}</span>{amt.amount}</> : '—'}</div>
          {b.payee && <div className="b-payee">{String(b.payee)}</div>}
          {b.reference && <div className="b-ref">Reference <b>{String(b.reference)}</b></div>}
        </div>
      );
    }
    case 'core/action-list':
      return (
        <div className="b-action">
          <div className="b-title">{String(b.title ?? 'This action')}{b.risk === 'high' && <span className="b-risk">needs care</span>}</div>
          {b.summary && <div className="b-summary">{String(b.summary)}</div>}
        </div>
      );
    case 'core/key-value':
      return <div className="b-kv"><span>{String(b.label ?? '')}</span><b>{String(b.value ?? '')}</b></div>;
    case 'core/text':
      return <div className="b-text">{String(b.text ?? '')}</div>;
    case 'core/risk-note':
      return <div className="b-risknote"><Alert size={15} /><span>{String(b.text ?? '')}</span></div>;
    case 'core/agent-note':
      return (
        <div className="b-note">
          <div className="b-note-lead">From the assistant · not verified</div>
          <div className="b-note-text">{String(b.text ?? '')}</div>
        </div>
      );
    default:
      return <div className="b-unknown"><Alert size={15} /> This request contains details this app can't display{block.critical ? ' — decline it.' : '.'}</div>;
  }
}
