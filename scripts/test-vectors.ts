// Golden-vector self-test for the frozen crypto core. Determinism = no drift.
import { canonicalize, hashJcs, approvalChallenge, outcomesHash, DOMAIN_DECISION, assertVocabId, registries, UnknownVocabError, tier } from '@botauth/protocol';
import assert from 'node:assert';

let n = 0;
const ok = (name: string, cond: boolean) => { assert(cond, name); console.log(`  ok  ${name}`); n++; };

// JCS: key ordering + integer-only.
ok('jcs sorts keys', canonicalize({ b: 1, a: 2 }) === '{"a":2,"b":1}');
ok('jcs nests', canonicalize({ z: [3, 2, 1], a: { y: 1, x: 2 } }) === '{"a":{"x":2,"y":1},"z":[3,2,1]}');
ok('jcs rejects floats', (() => { try { canonicalize({ a: 1.5 }); return false; } catch { return true; } })());
ok('jcs stable across runs', hashJcs({ a: 1, b: [1, 2] }) === hashJcs({ b: [1, 2], a: 1 }));
ok('hash is self-describing', hashJcs({ a: 1 }).startsWith('sha256:'));

// Challenge preimage determinism + sensitivity.
const pre = {
  typ: DOMAIN_DECISION, broker: 'https://b.example/t/tnt_1', tenant: 'tnt_1', solicitation: 'sol_1',
  proposalHash: 'sha256:AAA', blocksHash: 'sha256:BBB', outcomesHash: 'sha256:CCC',
  decider: 'dcd_1', endpoint: 'end_1', credential: 'crd_1', nonce: 'nnnnnnnn', iatMs: 1000, expMs: 61000,
} as const;
const c1 = approvalChallenge(pre);
const c2 = approvalChallenge({ ...pre });
ok('challenge deterministic', c1.b64 === c2.b64);
ok('challenge sensitive to blocksHash', approvalChallenge({ ...pre, blocksHash: 'sha256:XXX' }).b64 !== c1.b64);
ok('challenge sensitive to outcomes', approvalChallenge({ ...pre, outcomesHash: 'sha256:XXX' }).b64 !== c1.b64);
ok('outcomesHash order-independent', outcomesHash([{ actionId: 'act_b', outcome: 'approved' }, { actionId: 'act_a', outcome: 'denied' }]) === outcomesHash([{ actionId: 'act_a', outcome: 'denied' }, { actionId: 'act_b', outcome: 'approved' }]));

// Vocab grammar + fail-closed.
ok('vocab id valid core', (() => { try { assertVocabId('core/webauthn'); return true; } catch { return false; } })());
ok('vocab id valid reverse-dns', (() => { try { assertVocabId('com.stripe/refund'); return true; } catch { return false; } })());
ok('vocab id rejects dotted-type', (() => { try { assertVocabId('core.webauthn'); return false; } catch { return true; } })());
ok('evidence registry fail-closed', (() => { try { registries.evidence.get('core/nope'); return false; } catch (e) { return e instanceof UnknownVocabError; } })());
ok('webauthn strength 4', registries.evidence.get('core/webauthn').strength === 4);
ok('tap strength 0', registries.evidence.get('core/tap').strength === 0);

// Tier registry → closed risk/staleness.
ok('transaction tier rejects on stale feed', tier('core/transaction').staleness === 'reject');
ok('notify tier allows undo', tier('core/notify').undo === true);

console.log(`\n${n} vector assertions passed.`);
