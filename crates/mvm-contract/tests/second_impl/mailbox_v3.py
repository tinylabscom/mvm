#!/usr/bin/env python3
"""Independent decoder/encoder/verifier for V3 mailbox records, written from the byte contract alone.

Usage: mailbox_v3.py <fixtures_dir>
Spots where the written contract is silent are marked `spec gap`.
"""
import hashlib, json, os, sys

L = 2**252 + 27742317777372353535851937790883648493
P = 2**255 - 19
KIB, MIB = 1024, 1024 * 1024


class Err(Exception):
    pass


def sha(b):
    return hashlib.sha256(b).digest()


# ---------------------------------------------------------------- type codec
class R:
    def __init__(s, b):
        s.b, s.i = b, 0

    def take(s, n):
        if n < 0 or s.i + n > len(s.b):
            raise Err("truncated")
        v = s.b[s.i:s.i + n]
        s.i += n
        return v


def parse(r, t):
    k = t[0]
    if k == 'u':
        return int.from_bytes(r.take(t[1]), 'big')
    if k == 'id':
        return r.take(32)
    if k == 'fix':
        return r.take(t[1])
    if k == 'var':  # ('var', max, lenwidth)
        n = int.from_bytes(r.take(t[2]), 'big')
        if n > t[1]:  # bound checked before reading
            raise Err("length over bound")
        return r.take(n)
    if k == 'opt':
        p = r.take(1)[0]
        if p > 1:
            raise Err("bad presence byte")
        return parse(r, t[1]) if p else None
    if k == 'st':
        return {n: parse(r, ft) for n, ft in t[1]}
    if k == 'ls':  # ('ls', countwidth, entry, lo, hi, keyfn)
        n = int.from_bytes(r.take(t[1]), 'big')
        if n < t[3] or n > t[4]:
            raise Err("list count out of bounds")
        out = [parse(r, t[2]) for _ in range(n)]
        order(out, t[5])
        return out
    raise AssertionError(k)


def order(out, key):
    if key:
        ks = [key(e) for e in out]
        if any(a >= b for a, b in zip(ks, ks[1:])):
            raise Err("list not strictly ascending")


def enc(t, v):
    k = t[0]
    if k == 'u':
        return v.to_bytes(t[1], 'big')
    if k in ('id', 'fix'):
        return v
    if k == 'var':
        return len(v).to_bytes(t[2], 'big') + v
    if k == 'opt':
        return b'\0' if v is None else b'\1' + enc(t[1], v)
    if k == 'st':
        return b''.join(enc(ft, v[n]) for n, ft in t[1])
    if k == 'ls':
        return len(v).to_bytes(t[1], 'big') + b''.join(enc(t[2], e) for e in v)
    raise AssertionError(k)


U1, U2, U4, U8 = ('u', 1), ('u', 2), ('u', 4), ('u', 8)
ID = ('id',)
def V(m, w=2): return ('var', m, w)
def O(t): return ('opt', t)
def S(*f): return ('st', list(f))
def LS(e, lo, hi, key=None, cw=1): return ('ls', cw, e, lo, hi, key)

RDR = S(('principal', ID), ('role', U1))
rdr_key = lambda e: (e['principal'], e['role'])
ROLES = {1, 2, 3, 4, 5}
REASONS = set(range(0, 10))


def pow2_ok(n):
    return KIB <= n <= 2 * MIB and n & (n - 1) == 0


def printable(b):
    return all(0x20 <= x <= 0x7e for x in b)


def need(c, m):
    if not c:
        raise Err(m)




# ------------------------------------------------------------------ records
# name -> (type, maxbytes, signed, fields, validator)
REC = {}


def rec(ty, name, mx, signed, fields, check=None):
    REC[ty] = dict(name=name, max=mx, signed=signed, fields=fields, check=check)


def c_core(v):
    need(all(x['role'] in ROLES for x in v['readers']), "reader role")
    need(v['kind'] in (1, 2, 3), "kind")
    need(v['class'] in range(1, 7), "class")
    need(v['priority'] in (0, 1, 2), "priority")
    need(v['flags'] & ~3 == 0, "flags reserved")
    if v['kind'] == 3:
        need(v['in_reply_to'] is not None, "reply needs in-reply-to")
    if v['kind'] == 1:
        need(v['return_mailbox'] is not None, "call needs return mailbox")
    need(pow2_ok(v['padded']), "padded body size")
    need(not (v['flags'] & 2) or v['flags'] & 1, "may-be-carried needs safe-to-repeat")
    need(v['class'] != 2 or v['flags'] & 1, "supervision-class core needs safe-to-repeat")
    rp = v['result']
    if rp:
        need(1 <= rp['count'] <= 256 and rp['number'] <= rp['count'], "result part numbers")
        need((rp['p0'] is not None) == (rp['number'] > 0), "part-0 digest exactly on parts after 0")
        need((rp['count'] + 1) * KIB <= rp['total'] <= (rp['count'] + 1) * 2 * MIB, "result total out of bounds")


rec(1, 'core', 4096, True, [
    ('tenant', ID), ('domain', ID), ('sender', ID), ('boot', ID), ('epoch', U8), ('mailbox', ID),
    ('recipient', ID), ('message', ID), ('correlation', O(ID)), ('kind', U1), ('in_reply_to', O(ID)),
    ('return_mailbox', O(ID)), ('scope', V(64)), ('sequence', U8), ('created', U8), ('expires', U8),
    ('capability', ID), ('policy_epoch', U8), ('flags', U1), ('operation', O(ID)), ('priority', U1),
    ('group', O(S(('id', ID), ('version', U8)))),
    ('result', O(S(('id', ID), ('number', U2), ('count', U2), ('total', U8), ('p0', O(ID))))),
    ('class', U1), ('readers', LS(RDR, 1, 18, rdr_key)), ('body_id', ID), ('key_fp', ID),
    ('padded', U4), ('commitment', ID)], c_core)


def c_lock(v):
    need(v['role'] in ROLES, "role")
    kp = v['role'] in (3, 4)
    need((v['boot'] is None) == kp, "boot absent exactly for keeper/investigator")
    need(v['encap_alg'] == 1, "encap alg")
    need(len(v['encap_key']) == 1120, "encap key length")
    need(v['lock_signer'] in (1, 2), "lock signer")


rec(2, 'reader lock', 1536, True, [
    ('core_digest', ID), ('principal', ID), ('role', U1), ('boot', O(ID)), ('key_id', ID),
    ('encap_alg', U2), ('encap_key', V(65535)), ('sealed_key', ('fix', 48)), ('lock_signer', U1)], c_lock)

rec(3, 'envelope', 2202010, False, None)  # custom, below


def c_receipt(v):
    need(v['outcome'] in (1, 2), "outcome")
    need(v['tier'] in (1, 2, 3), "tier")
    # the caller holding the core checks unused readers-present bits; only bits past 18 are checked here.
    need(int.from_bytes(v['present'], 'big') & 0x3f == 0, "readers-present bits past 18")
    need(v['standby_absent'] in (0, 1), "standby absent")


rec(4, 'receipt', 512, True, [
    ('core_digest', ID), ('outcome', U1), ('tier', U1), ('hosts', U1), ('present', ('fix', 3)),
    ('standby_absent', U1), ('observed', U8), ('generation', U4)], c_receipt)


def c_permit(v):
    need(v['role'] in ROLES, "role")
    need(v['one_reply'] in (0, 1), "one reply flag")
    need(all(x['role'] in ROLES for x in v['caller_readers']), "caller reader role")
    need(v['handover'] in (0, 1), "handover")
    need(1 <= v['attempt'] <= 9, "attempt")
    need(v['deadline'] > v['issued'], "deadline not after issued")
    need((v['attempt'] == 9) == (v['handover'] == 1), "attempt 9 exactly when handover is 1")
    if not v['one_reply']:
        need(not v['caller_readers'], "caller readers only with a reply")


rec(5, 'permit', 2048, True, [
    ('request_digest', ID), ('core_digest', ID), ('receipt_digest', ID), ('receiver', ID), ('role', U1),
    ('boot', ID), ('epoch', U8), ('key_id', ID), ('sender_enrollment', ID), ('directory_version', U8),
    ('capability', ID), ('attempt', U1), ('handover', U1), ('issued', U8), ('deadline', U8),
    ('one_reply', U1), ('caller_readers', LS(RDR, 0, 18, rdr_key)), ('generation', U4)], c_permit)


def c_ack(v):
    need(v['outcome'] in (1, 2, 3, 4), "outcome")
    need(v['reason'] in REASONS, "reason")


rec(6, 'acknowledgement', 256, True, [('permit_digest', ID), ('outcome', U1), ('reason', U2)], c_ack)


def c_disp(v):
    need(v['disposition'] in range(1, 10), "disposition")
    need(v['reason'] in REASONS, "reason")
    need((v['reply_digest'] is not None) == (v['disposition'] == 7), "reply digest exactly for replied")


rec(7, 'disposition', 512, True, [
    ('core_digest', ID), ('disposition', U1), ('reason', U2), ('epoch', U8), ('observed', U8),
    ('generation', U4), ('reply_digest', O(ID))], c_disp)

def c_cert(v):
    need(v['generation'] >= 1, "generation 0")
    need(v['retires_upto'] < v['generation'], "retires-up-to not below own generation")
    need(v['expires'] > v['not_before'], "expiry not after not-before")


rec(8, 'working key certificate', 512, True, [
    ('host', ID), ('tenant', ID), ('domain', ID), ('mailbox', ID), ('generation', U4),
    ('working_key', ('fix', 32)), ('not_before', U8), ('expires', U8), ('retires_upto', U4)], c_cert)


def c_enroll(v):
    a = v['attestation']
    # attestation type is opaque.
    if a:
        need(len(a['evidence']) <= 16384, "evidence")
    # suites list advertises: unknown values are kept.


rec(9, 'enrollment', 20480, True, [
    ('mailbox', ID), ('principal', ID), ('plan', ID), ('boot', ID), ('epoch', U8),
    ('signing_key', ('fix', 32)), ('agreement_key', ('fix', 1216)), ('challenge_digest', ID),
    ('secret_digest', ID), ('attestation', O(S(('type', U2), ('evidence', V(16384))))),
    ('suites', LS(U2, 1, 8, lambda e: e))], c_enroll)


def c_roster(v):
    need(v['version'] >= 1, "version 0")
    for d in v['devices']:
        need(d['rights'] & ~0x1f == 0, "rights reserved bits")


rec(10, 'roster', 24576, True, [
    ('box', ID), ('version', U8), ('owner_key', ('fix', 32)), ('recovery_key', ('fix', 32)),
    ('waiting', U8), ('supervisor', ID), ('host_keys', LS(('fix', 32), 1, 4, None)),
    ('devices', LS(S(('principal', ID), ('signing_key', ('fix', 32)), ('agreement_key', ('fix', 1216)),
                     ('rights', U2)), 0, 16, lambda e: e['principal']))], c_roster)

rec(11, 'owner recovery', 512, True, [
    ('box', ID), ('old_owner', ('fix', 32)), ('new_owner', ('fix', 32)), ('issued', U8)],
    lambda v: need(v['old_owner'] != v['new_owner'], "new owner equals old"))


def c_manifest(v):
    need(1 <= v['part_count'] <= 256, "part count")
    need(len(v['commitments']) == v['part_count'], "one commitment per part")
    need((v['part_count'] + 1) * KIB <= v['total'] <= (v['part_count'] + 1) * 2 * MIB, "total out of bounds")


rec(12, 'manifest', 8704, False, [
    ('result_id', ID), ('part_count', U2), ('total', U8), ('whole_digest', ID),
    ('commitments', LS(ID, 1, 255, None, cw=2))], c_manifest)
REC[12]['fields'][4] = ('commitments', ('ls', 2, ID, 1, 256, None))

rec(13, 'challenge', 1536, True, [
    ('mailbox', ID), ('principal', ID), ('boot', ID), ('host_time', U8), ('encap_alg', U2),
    ('encap_key', V(65535)), ('sealed_secret', ('fix', 48))],
    lambda v: (need(v['encap_alg'] == 1 and len(v['encap_key']) == 1120, "encap")))


def dir_key(e):
    return (e['principal'], e['role'], sha(e['agreement_key']))


def c_dir(v):
    need(v['version'] >= 1, "version 0")
    cnt = {}
    for e in v['entries']:
        need(e['role'] in ROLES, "role")
        k = (e['principal'], e['role'])
        need(e['key_state'] in (1, 2), "key state")
        c = cnt.setdefault(k, [0, 0])
        c[e['key_state'] - 1] += 1
        need(c[0] <= 1 and c[1] <= 1, "more than one current or one retiring entry for a (principal, role)")
    need(len(cnt) <= 18, "more than 18 (principal, role) pairs")


rec(14, 'directory', 49152, True, [
    ('mailbox', ID), ('version', U8),
    ('entries', LS(S(('principal', ID), ('role', U1), ('signing_key', ('fix', 32)),
                     ('agreement_key', ('fix', 1216)), ('enrollment', ID), ('boot', ID), ('epoch', U8), ('key_state', U1)),
                   1, 36, dir_key))], c_dir)



def c_cap(v):
    need(v['operations'] & ~0x1f == 0, "operations reserved bits")
    need(all(printable(c) for c in v['content_types']), "content type bytes")
    need(v['min_epoch'] <= v['max_epoch'], "min epoch above max")
    need(v['expires'] > v['not_before'], "expiry not after not-before")
    need(pow2_ok(v['max_padded']), "max padded body size")
    need(v['kinds'] & ~0x7 == 0, "kinds reserved bits")
    need(v['classes'] & ~0x3f == 0, "classes reserved bits")
    need(v['priority'] in (0, 1, 2), "priority")
    need(1 <= v['attempts'] <= 8, "attempts")
    need(v['may_carry'] in (0, 1), "may carry")


rec(15, 'capability', 8192, True, [
    ('id', ID), ('issuer', ID), ('subject', ID), ('tenant', ID), ('domain', ID), ('mailbox', ID),
    ('recipient', ID), ('operations', U2), ('kinds', U1), ('classes', U2), ('priority', U1),
    ('content_types', LS(V(128), 1, 32, lambda e: e)), ('handling_ms', U4), ('attempts', U1),
    ('may_carry', U1), ('max_padded', U4), ('per_minute', U4), ('outstanding', U4), ('queue_bytes', U8),
    ('min_epoch', U8), ('max_epoch', U8), ('policy_epoch', U8), ('not_before', U8), ('expires', U8),
    ('revocation_id', ID)], c_cap)

rec(16, 'recovery cancellation', 256, True, [('box', ID), ('recovery_digest', ID)])
rec(17, 'receive request', 512, True, [
    ('mailbox', ID), ('principal', ID), ('boot', ID), ('epoch', U8), ('counter', U8), ('nonce', ID),
    ('core_digest', O(ID)), ('part_number', O(U2))],
    lambda v: (need(v['part_number'] is None or v['core_digest'] is not None, "part number without core digest"),
               need(v['counter'] >= 1, "counter 0")))
rec(18, 'enrollment request', 1536, False, [
    ('mailbox', ID), ('principal', ID), ('boot', ID), ('nonce', ID), ('agreement_key', ('fix', 1216))])
def c_genstmt(v):
    need(v['generation'] >= 1, "generation 0")
    # Spec: "A generation statement's roster version is 0 exactly when its roster digest is all zero;
    # either alone is refused."
    need((v['roster_version'] == 0) == (v['roster_digest'] == bytes(32)), "roster version and digest disagree")


rec(19, 'generation statement', 512, True, [
    ('host', ID), ('tenant', ID), ('mailbox', ID), ('nonce', ID), ('generation', U4), ('roster_version', U8), ('roster_digest', ID), ('host_time', U8)],
    c_genstmt)
rec(20, 'revocation snapshot', 4096, True, [
    ('domain', ID), ('version', U8), ('issued', U8), ('expires', U8),
    ('revocations', LS(ID, 0, 64, lambda e: e))],
    lambda v: (need(v['expires'] > v['issued'], "expiry not after issue"), need(v['version'] >= 1, "version 0")))
rec(21, 'recovery effective', 256, True, [
    ('box', ID), ('recovery_digest', ID), ('started', U8), ('effective', U8), ('new_owner', ('fix', 32))],
    lambda v: need(v['effective'] > v['started'], "effective not after started"))


rec(22, 'rotation request', 1792, True, [
    ('mailbox', ID), ('principal', ID), ('boot', ID), ('counter', U8), ('nonce', ID),
    ('new_signing_key', ('fix', 32)), ('new_agreement_key', ('fix', 1216))],
    lambda v: need(v['counter'] >= 1, "counter 0"))
rec(23, 'approval answer', 512, True, [
    ('mailbox', ID), ('device', ID), ('box_call_digest', ID), ('approval_core_digest', ID),
    ('operation', ID), ('typed_request_digest', ID), ('decision', U1), ('answered', U8)],
    lambda v: need(v['decision'] in (1, 2), "decision"))


# ----------------------------------------------------------- record decoding
def decode(b, ty=None, admit=None):
    """Return dict(type, fields, raw-derived pieces). Raises Err. admit: see decode_envelope."""
    if len(b) < 9:
        raise Err("short")
    if b[:4] != b'MVM3':
        raise Err("bad magic")
    t = b[4]
    d = REC.get(t)
    if d is None:
        raise Err("unknown record type")
    if ty is not None and t != ty:
        raise Err("record type mismatch")
    if len(b) > d['max']:
        raise Err("over maximum bytes")
    if int.from_bytes(b[5:7], 'big') != 3:
        raise Err("unknown version")
    if int.from_bytes(b[7:9], 'big') != 1:
        raise Err("unknown suite")
    r = R(b)
    r.i = 9
    out = dict(type=t, name=d['name'])
    if t == 3:
        out['fields'] = decode_envelope(r, admit)
    else:
        out['fields'] = parse(r, ('st', d['fields']))
    out['signed_end'] = r.i
    if d['signed']:
        if int.from_bytes(r.take(2), 'big') != 1:
            raise Err("unknown signature algorithm")
        out['signer'] = r.take(32)
        out['sig_end'] = r.i
        out['sig'] = r.take(64)
    if r.i != len(b):
        raise Err("trailing bytes")
    if d['check']:
        d['check'](out['fields'])
    return out


def encode(rc):
    t = rc['type']
    d = REC[t]
    out = b'MVM3' + bytes([t]) + (3).to_bytes(2, 'big') + (1).to_bytes(2, 'big')
    out += encode_envelope(rc['fields']) if t == 3 else enc(('st', d['fields']), rc['fields'])
    if d['signed']:
        out += (1).to_bytes(2, 'big') + rc['signer'] + rc['sig']
    return out


def digest(b, rc):
    return sha(b[:rc['signed_end']]) if REC[rc['type']]['signed'] else sha(b)


def transcript(b, rc):
    nm = rc['name'].replace(' ', '-')
    return b"mvm.mailbox.v3." + nm.encode() + b'\0' + b[:rc['sig_end']]


# ------------------------------------------------------------------ envelope
PARSE_ONLY = object()  # full decode only; the caller runs the envelope checks in its own order


def decode_envelope(r, admit=None):
    """admit: (permit_callers as (principal, role) pairs, no_standby_at_acceptance) for a destination
    accepting the envelope. A plain decode lacks that context and skips the listed-reader rule."""
    clen = int.from_bytes(r.take(2), 'big')
    core_b = r.take(clen)
    core = decode(core_b, 1)
    n = r.take(1)[0]
    if n > 18:
        raise Err("too many locks")
    locks = []
    for _ in range(n):
        lb = r.take(int.from_bytes(r.take(2), 'big'))
        locks.append((lb, decode(lb, 2)))
    nonce = r.take(12)
    cl = int.from_bytes(r.take(4), 'big')
    if cl > 2 * MIB + 16:
        raise Err("ciphertext over bound")
    ct = r.take(cl)
    kc = r.take(32)  # key commitment: last field; checking it against the key needs the key
    cf = core['fields']
    # lock list order belongs to "full decode", so it precedes the length and digest checks.
    ks = [(f['principal'], f['role'], f['key_id']) for f in (lk['fields'] for _, lk in locks)]
    order(ks, lambda e: e)
    fields = dict(core=core_b, locks=[lb for lb, _ in locks], nonce=nonce, ct=ct, kc=kc)
    if admit is PARSE_ONLY:
        return fields
    need(cl == cf['padded'] + 16, "ciphertext-length")
    part = cf['result'] is not None and cf['result']['number'] > 0
    need(not (part and locks), "locks-on-a-part")
    cd = digest(core_b, core)
    need(all(lk['fields']['core_digest'] == cd for _, lk in locks), "lock-for-other-core")
    if admit is not None:
        check_listed(cf, [lk['fields'] for _, lk in locks], *admit)
    have = {(k[0], k[1]) for k in ks}
    if not part:
        need(all((x['principal'], x['role']) in have for x in cf['readers']), "missing-reader-lock")
    need(sha(nonce + ct + kc) == cf['commitment'], "commitment-mismatch")
    return fields


def check_listed(core, locks, permit_callers, no_standby):
    listed = {(x['principal'], x['role']) for x in core['readers']}
    named = listed | set(permit_callers) if core['kind'] == 3 else listed  # permit callers: replies only
    for lk in locks:
        need(lk['principal'] in {p for p, _ in named}, "lock-for-unlisted-reader")
        standby = no_standby and lk['role'] == 2 and (lk['principal'], 1) in listed
        need((lk['principal'], lk['role']) in named or standby, "lock-for-unlisted-role")


def encode_envelope(f):
    c = encode(decode(f['core'], 1))
    o = len(c).to_bytes(2, 'big') + c + bytes([len(f['locks'])])
    for lb in f['locks']:
        e = encode(decode(lb, 2))
        o += len(e).to_bytes(2, 'big') + e
    return o + f['nonce'] + len(f['ct']).to_bytes(4, 'big') + f['ct'] + f['kc']


# ---------------------------------------------------------------- contexts and lock acceptance
def key_commitment(key, nonce):
    return sha(b"mvm.mailbox.v3.keycommit\0" + key + nonce)


def lock_seal_context(f, core_digest):
    return b"mvm.mailbox.v3.hpke.lock\0" + core_digest + f['principal'] + bytes([f['role']]) + f['key_id']


def challenge_seal_context(mailbox, principal, boot):
    return b"mvm.mailbox.v3.hpke.challenge\0" + mailbox + principal + boot


def session_request_message(mailbox, principal, boot):
    return b"mvm.mailbox.v3.session\0" + mailbox + principal + boot


def envelope_lock_reason(b, permit_callers, no_standby):
    """None to accept, else the first failing check in the stated order."""
    try:
        decode(b, 3, (permit_callers, no_standby))
    except Err as e:
        return str(e)
    return None


def reader_lock_reason(lock, boot, current, retiring):
    if lock['boot'] != boot:
        return "other-boot"
    if lock['key_id'] not in (current, retiring):
        return "other-key"
    return None


def new_lock_reason(lock, directory, plan_keys, roster=None):
    """plan_keys: (principal, role, key identifier) triples the plan names."""
    if lock['role'] in (3, 4):
        ok = (lock['principal'], lock['role'], lock['key_id']) in plan_keys
        return None if ok else "unlisted-key"
    if lock['role'] == 5:  # a device has no directory entry: the roster alone, and none means no key
        ok = any(d['principal'] == lock['principal'] and sha(d['agreement_key']) == lock['key_id']
                 for d in (roster['devices'] if roster else []))
        return None if ok else "unlisted-key"
    # The directory states the current role, which may differ from the lock's, so role is not matched.
    mine = [e for e in directory['entries']
            if e['principal'] == lock['principal'] and sha(e['agreement_key']) == lock['key_id']]
    if not mine:
        return "unlisted-key"
    if any(e['key_state'] == 2 for e in mine):
        return "retiring-key"
    return "other-boot" if any(e['boot'] != lock['boot'] for e in mine) else None


def check_contexts(doc, miss):
    h = bytes.fromhex
    v = doc['key_commitment']
    if key_commitment(h(v['key']), h(v['nonce'])).hex() != v['digest_hex']:
        miss("contexts key_commitment differs")
    v = doc['lock_seal']
    lock = decode(h(v['lock_hex']), 2)['fields']
    if lock_seal_context(lock, lock['core_digest']).hex() != v['context_hex']:
        miss("contexts lock_seal differs")
    for name, fn, out in (('challenge_seal', challenge_seal_context, 'context_hex'),
                          ('session_request', session_request_message, 'message_hex')):
        v = doc[name]
        if fn(h(v['mailbox']), h(v['principal']), h(v['boot'])).hex() != v[out]:
            miss("contexts %s differs" % name)


def check_lock_acceptance(doc, miss):
    """Returns the number of cases checked per group."""
    def h(x):
        return None if x is None else bytes.fromhex(x)

    def fields(x, ty):
        return decode(h(x), ty)['fields']

    groups = {
        'envelope': lambda v: envelope_lock_reason(h(v['bytes_hex']),
                                                   [(h(c['principal']), c['role']) for c in v['permit_callers']],
                                                   v['no_standby_at_acceptance']),
        'reader': lambda v: reader_lock_reason(fields(v['lock_hex'], 2), h(v['boot']), h(v['current_key_id']),
                                               h(v['retiring_key_id'])),
        'new_lock': lambda v: new_lock_reason(
            fields(v['lock_hex'], 2), fields(v['directory_hex'], 14),
            {(h(k['principal']), k['role'], h(k['key_id'])) for k in v['plan_keys']}),
    }
    counts = {}
    for g, run in groups.items():
        cases = doc.get(g, [])
        counts[g] = len(cases)
        if not cases:
            miss("lock-acceptance group %s is empty" % g)
        for i, v in enumerate(cases):
            try:
                got = run(v)
            except Err as e:
                got = "record refused: %s" % e
            if got != v['reason']:  # None means accept, so this compares verdict and reason
                miss("lock-acceptance %s[%d] (%s): got %s, fixture %s" % (g, i, v['why'], got, v['reason']))
    return counts


# ------------------------------------------------------------------ body
def decode_body(b):
    if not pow2_ok(len(b)):
        raise Err("padded size not a power of two in range")
    r = R(b)
    f = dict(ct=parse(r, V(128)), ver=parse(r, U2), cause=parse(r, O(ID)), trace=parse(r, V(128)))
    n = int.from_bytes(r.take(4), 'big')
    if n > MIB:
        raise Err("value over 1 MiB")
    need(printable(f['ct']), "content type bytes")
    f['value'] = r.take(n)
    used = r.i
    need(len(b) == max(KIB, 1 << (used - 1).bit_length()), "not the smallest padded size")
    need(not any(b[used:]), "non-zero padding")
    return f


def encode_body(f):
    h = enc(V(128), f['ct']) + enc(U2, f['ver']) + enc(O(ID), f['cause']) + enc(V(128), f['trace']) \
        + len(f['value']).to_bytes(4, 'big') + f['value']
    return h + bytes(max(KIB, 1 << (len(h) - 1).bit_length()) - len(h))


# ------------------------------------------------------------------ ed25519
def _any_point(b):
    """(point, canonical) for any encoding of a curve point, or (None, False)."""
    n = int.from_bytes(b, 'little')
    sign, raw = n >> 255, n & ((1 << 255) - 1)
    y = raw % P
    d = -121665 * pow(121666, -1, P) % P
    x2 = (y * y - 1) * pow(d * y * y + 1, -1, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    if (x * x - x2) % P:
        return None, False
    canonical = raw < P and not (x == 0 and sign)
    if x & 1 != sign:
        x = -x % P
    return (x, y), canonical


def _add(a, b):
    d = -121665 * pow(121666, -1, P) % P
    (x1, y1), (x2, y2) = a, b
    t = d * x1 * x2 * y1 * y2 % P
    return ((x1 * y2 + x2 * y1) * pow(1 + t, -1, P) % P, (y1 * y2 + x1 * x2) * pow(1 - t, -1, P) % P)


def small_order(p):
    for _ in range(3):
        p = _add(p, p)
    return p == (0, 1)


def _mul(k, pt):
    acc = (0, 1)
    while k:
        if k & 1:
            acc = _add(acc, pt)
        pt = _add(pt, pt)
        k >>= 1
    return acc


_BY = 4 * pow(5, -1, P) % P
_BASE = _any_point(_BY.to_bytes(32, 'little'))[0]  # base point has even x, so sign bit 0


def strict_reason(pub, sig, msg):
    """None, or the first broken rule in the stated order (the key identifier rule is the caller's)."""
    rb, sb = sig[:32], sig[32:]
    points = []
    for enc_pt, off, noncanon, small in ((pub, "KeyNotOnCurve", "NonCanonicalKey", "SmallOrderKey"),
                                         (rb, "RNotOnCurve", "NonCanonicalR", "SmallOrderR")):
        pt, canonical = _any_point(enc_pt)
        if pt is None:
            return off
        if not canonical:
            return noncanon
        if small_order(pt):
            return small
        points.append(pt)
    a, r = points
    s = int.from_bytes(sb, 'little')
    if s >= L:
        return "NonCanonicalS"
    k = int.from_bytes(hashlib.sha512(rb + pub + msg).digest(), 'little') % L
    return None if _mul(s, _BASE) == _add(r, _mul(k, a)) else "Invalid"


def strict_verify(pub, sig, msg):
    """RFC 8032 cofactorless check with canonical encodings, S < L, small-order A and R refused."""
    return len(pub) == 32 and len(sig) == 64 and strict_reason(pub, sig, msg) is None


# RFC 8032 test vector 1 (empty message)
_TV_PUB = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
_TV_SIG = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")


def self_test():
    res = {}
    big = _TV_SIG[:32] + (int.from_bytes(_TV_SIG[32:], 'little') + L).to_bytes(32, 'little')
    ident = b'\1' + bytes(31)
    res['valid RFC 8032 vector verifies'] = strict_verify(_TV_PUB, _TV_SIG, b'')
    res['S+L refused'] = not strict_verify(_TV_PUB, big, b'')
    res['identity key refused'] = not strict_verify(ident, ident + bytes(32), b'')
    res['small-order R refused'] = not strict_verify(_TV_PUB, ident + _TV_SIG[32:], b'')
    res['altered message refused'] = not strict_verify(_TV_PUB, _TV_SIG, b'x')
    return res


def result_total_ok(cores, manifest=None):
    """For a caller holding every part. cores: decoded core field dicts of parts 0..count in order.
    The total each core states equals the sum of the padded sizes of every part (part 0 included), and
    when the manifest's decoded fields are given, equals the manifest record's own total."""
    t = cores[0]['result']['total']
    ok = len(cores) == cores[0]['result']['count'] + 1 and all(c['result']['total'] == t for c in cores) \
        and t == sum(c['padded'] for c in cores)
    return ok and (manifest is None or manifest['total'] == t)


def permit_reply_ok(permit, core, cap):
    """Permit cross-field rule: one-reply-allowed is 1 exactly when the core is a call whose capability
    may reply: the capability's operations reply bit (operations bit 2)."""
    may = core['kind'] == 1 and bool(cap['operations'] & (1 << 2))
    return (permit['one_reply'] == 1) == may


# ---------------------------------------------------------------- typed approval request
def decode_typed_request(b):
    """action code (2), target length (2), target, operation ID (32). Target at most 256 bytes of printable
    ASCII with no double quote or backslash, 1 to 256 bytes. Action code 0 is refused."""
    r = R(b)
    code = int.from_bytes(r.take(2), 'big')
    need(code != 0, "action code 0")
    n = int.from_bytes(r.take(2), 'big')
    if not 1 <= n <= 256:
        raise Err("target length out of 1..256")
    t = r.take(n)
    need(printable(t) and b'"' not in t and b'\\' not in t, "target bytes")
    op = r.take(32)
    if r.i != len(b):
        raise Err("trailing bytes")
    return code, t, op


def typed_request_bytes(code, target, op):
    return code.to_bytes(2, 'big') + len(target).to_bytes(2, 'big') + target + op


def typed_request_digest(b):
    return sha(b"mvm.approval.request" + b)


def operation_id(box, identifier):
    return sha(b"mvm.approval.operation" + box + identifier)


# ---------------------------------------------------------------- channel frames
FRAME_MAX = 2300000
REFUSAL_REASONS = range(1, 10)


def _rec_lp(r, w, ty):
    b = r.take(int.from_bytes(r.take(w), 'big'))
    decode(b, ty)
    return b


RECORD_DELIVERY_TYPES = {4, 10, 11, 16, 19, 21, 23}


def frame_body(kind, body):
    r = R(body)
    if kind == 9:
        # 96 bytes for a guest, 160 for a device; the authority checks which applies.
        need(len(body) in (96, 160), "session challenge request length")
        return
    if kind == 11:
        # any defined record type, fully decoded; the authority checks the type against the submitter.
        _rec_lp(r, 4, None)
    elif kind == 12:
        need(_rec_lp(r, 4, None)[4] in RECORD_DELIVERY_TYPES, "record type not deliverable")
    elif kind in (13, 14):
        r.take(32)
    elif kind == 1:
        decode(body, 17)
        return
    if kind == 2:
        _rec_lp(r, 2, 5)
        _rec_lp(r, 4, 3)
        _rec_lp(r, 2, 14)
        n = r.take(1)[0]
        if n > 4:
            raise Err("too many certificates")
        for _ in range(n):
            _rec_lp(r, 2, 8)
    elif kind == 3:
        r.take(32)
    elif kind == 4:
        r.take(34)
    elif kind == 5:
        eb = _rec_lp(r, 4, 3)
        rp = decode(decode(eb, 3)['fields']['core'], 1)['fields']['result']
        need(rp is not None and rp['number'] > 0, "part frame needs a core numbered above 0")
    elif kind == 6:
        r.take(32)
        if int.from_bytes(r.take(2), 'big') not in REFUSAL_REASONS:
            raise Err("unknown refusal reason")
    elif kind == 7:
        r.take(36)
    elif kind == 8:
        decode(body, 8)
        return
    elif kind == 10:
        decode(body, 13)
        return
    if r.i != len(body):
        raise Err("trailing bytes in frame body")


def decode_frame(b):
    """One frame: kind (1), body length (4, at most 2,300,000), body. A body length that differs from
    the bytes present is refused in both directions (truncated / trailing)."""
    r = R(b)
    kind = r.take(1)[0]
    n = int.from_bytes(r.take(4), 'big')
    if not 1 <= kind <= 14:
        raise Err("unknown kind")
    if n > FRAME_MAX:
        raise Err("body length over bound")
    body = r.take(n)
    if r.i != len(b):
        raise Err("trailing bytes")
    frame_body(kind, body)
    return kind, body


def encode_frame(kind, body):
    return bytes([kind]) + len(body).to_bytes(4, 'big') + body


def part_consistent(p0b, pb):
    """Accept a later result part against part 0: every core field equal except message ID, part number,
    part-0 digest and the body fields."""
    try:
        zr = decode(p0b, 1)
        z, p = zr['fields'], decode(pb, 1)['fields']
    except Err:
        return False
    if z['result'] is None or p['result'] is None or z['result']['number'] != 0 or p['result']['number'] == 0:
        return False
    if p['result']['p0'] != digest(p0b, zr):
        return False
    skip = {'message', 'created', 'sequence', 'body_id', 'padded', 'commitment'}  # key_fp must equal part 0's
    for k in z:
        if k in skip:
            continue
        if k == 'result':
            a, b = dict(z[k]), dict(p[k])
            for x in (a, b):
                x.pop('number'), x.pop('p0')
            if a != b:
                return False
        elif z[k] != p[k]:
            return False
    return True


# ------------------------------------------------------------ verification
# A refusal is Err(label); labels nest as Outer(Inner). Where the contract states no order between two
# checks the order here is a choice (`spec gap`).
H = bytes.fromhex
ACCEPTANCE_NOW = 150


def wrap(label, fn, *args):
    try:
        return fn(*args)
    except Err as e:
        raise Err("%s(%s)" % (label, e))


def check_sig(pub, b, rc):
    need(sha(pub) == rc['signer'], "KeyIdMismatch")
    why = strict_reason(pub, rc['sig'], transcript(b, rc))
    need(why is None, "Strict(%s)" % why)


def pinned_signer(trust, rc):
    keys = [H(k) for k in trust['pinned_hex']]
    need(1 <= len(keys) <= 4, "PinnedKeys")
    for k in keys:
        if sha(k) == rc['signer']:
            return k
    raise Err("UnpinnedSigner")


def judge_certificate(b, trust, mailbox, now, first_seen):
    rc = decode(b, 8)
    wrap("CertificateSignature", check_sig, pinned_signer(trust, rc), b, rc)
    f = rc['fields']
    need(f['tenant'] == H(trust['tenant_hex']), "OtherTenant")
    need(f['domain'] == H(trust['domain_hex']), "OtherDomain")
    need(f['mailbox'] == mailbox, "OtherMailbox")
    at = now if first_seen is None else first_seen
    need(at >= f['not_before'], "NotYetValid")
    need(at < f['expires'], "Expired")  # spec gap: the boundary instants
    for g in trust['generations'] if first_seen is None else []:
        # spec gap: a record already held is taken to predate both the retirement and the floor.
        if (H(g['host_hex']), H(g['mailbox_hex'])) == (f['host'], f['mailbox']):
            need(f['generation'] > g['retired_up_to'], "Retired")
            need(f['generation'] >= g['floor'], "BelowFloor")
    return f


def judge_statement(b, trust, host, mailbox, nonce):
    rc = decode(b, 19)
    wrap("StatementSignature", check_sig, pinned_signer(trust, rc), b, rc)
    f = rc['fields']
    need(f['tenant'] == H(trust['tenant_hex']), "OtherTenant")
    need(f['host'] == host, "OtherHost")
    need(f['mailbox'] == mailbox, "OtherMailbox")
    need(f['nonce'] == nonce, "OtherNonce")
    return f


def judge_chain(cert_b, b, ty, trust, mailbox, now, first_seen, core_b=None):
    """mailbox is the one the verifier expects. A receipt, permit or disposition (types 4, 5, 7) is judged
    against core_b, the core it names; a challenge or directory names its mailbox itself."""
    delivery = ty in (4, 5, 7)
    assert delivery or ty in (13, 14), ty  # nothing else can be bound to a mailbox
    cert = judge_certificate(cert_b, trust, mailbox, now, first_seen)
    rc = decode(b, ty)
    f = rc['fields']
    need(sha(cert['working_key']) == rc['signer'], "OtherWorkingKey")
    wrap("RecordSignature", check_sig, cert['working_key'], b, rc)
    if delivery:
        core = decode(core_b, 1)
        need(f['core_digest'] == digest(core_b, core), "OtherCore")
        need(core['fields']['mailbox'] == mailbox, "OtherMailbox")
        need(core['fields']['tenant'] == H(trust['tenant_hex']), "OtherTenant")
        need(core['fields']['domain'] == H(trust['domain_hex']), "OtherDomain")
        need(f['generation'] == cert['generation'], "GenerationMismatch")
    else:
        need(f['mailbox'] == cert['mailbox'], "OtherMailbox")
    # Host time is what a challenge and a permit carry; a disposition's observed time is not.
    host_time = f['host_time'] if ty == 13 else f['issued'] if ty == 5 else 0
    need(host_time <= cert['expires'], "TimeBeyondCertificate")
    return rc, cert


def judge_directory(cert_b, b, trust, mailbox, now, held):
    rc, cert = wrap("Chain", judge_chain, cert_b, b, 14, trust, mailbox, now, None)
    f = rc['fields']
    need(all(e['role'] in (1, 2) for e in f['entries']), "RoleNotListed")
    if held:
        new = (cert['generation'], f['version'])
        old = (held['generation'], held['version'])
        need(new >= old, "NotNewer")
        need(new != old or digest(b, rc) == H(held['digest_hex']), "Conflicting")
    return f


def v_signature(c):
    b = H(c['record_hex'])
    check_sig(H(c['public_key_hex']), b, decode(b))


def v_certificate(c):
    b, mailbox = H(c['record_hex']), H(c['mailbox_hex'])
    if c['kind'] == 'certificate':
        judge_certificate(b, c['trust'], mailbox, c['now'], c['first_seen'])
    elif c['kind'] == 'statement':
        judge_statement(b, c['trust'], H(c['host_hex']), mailbox, H(c['nonce_hex']))
    else:
        raise AssertionError(c['kind'])


def v_chain(c):
    ty = next(t for t, d in REC.items() if d['name'].replace(' ', '-') == c['record'].replace(' ', '-'))
    judge_chain(H(c['certificate_hex']), H(c['record_hex']), ty, c['trust'], H(c['mailbox_hex']),
                c['now'], c['first_seen'], H(c['core_hex']))


def v_directory(c):
    judge_directory(H(c['certificate_hex']), H(c['directory_hex']), c['trust'], H(c['mailbox_hex']),
                    c['now'], c['held'])


def v_roster(c):
    b = H(c['roster_hex'])
    rc = decode(b, 10)
    f = rc['fields']
    if c['kind'] == 'approval':
        ab = H(c['answer_hex'])
        arc = decode(ab, 23)
        dev = next((d for d in f['devices'] if d['principal'] == arc['fields']['device']), None)
        need(dev is not None, "UnknownDevice")
        wrap("Signature", check_sig, dev['signing_key'], ab, arc)
        need(dev['rights'] & (1 << 4), "NoApproveRight")
        return
    assert c['kind'] == 'roster', c['kind']
    st = None
    if c['statement_hex']:
        st = wrap("Statement", judge_statement, H(c['statement_hex']), c['trust'], H(c['host_hex']),
                  H(c['mailbox_hex']), H(c['nonce_hex']))
    held, v, plan = c['held'], f['version'], c['plan']
    repeat = held is not None and (held['version'], H(held['digest_hex'])) == (v, digest(b, rc))
    # the current owner signs; only the held roster is judged under the key recorded with it
    wrap("OwnerSignature", check_sig, H(held['owner_hex'] if repeat else c['owner_hex']), b, rc)
    need(f['box'] == H(c['box_hex']), "OtherBox")
    assert c['role'] in ('authority', 'holder'), c['role']
    authority = c['role'] == 'authority'
    hv = held['version'] if held else None
    again = hv == v
    if again:  # the roster already held is taken again; another at its version never
        need(H(held['digest_hex']) == digest(b, rc), "Conflicting")
    if authority:  # only the next version, which is 1 when it holds none
        ok = v == (hv or 0) + 1
    else:
        ok = (hv is not None and v == hv + 1) or (
            st is not None and (hv is None or v > hv)
            and (st['roster_version'], st['roster_digest']) == (v, digest(b, rc)))
    need(again or ok, "VersionNotNext")
    if authority:
        need(f['supervisor'] == H(plan['supervisor_hex']), "OtherSupervisor")
        need(f['host_keys'] == [H(k) for k in plan['authority_keys_hex']], "OtherAuthorityKeys")
        need(f['waiting'] >= plan['recovery_wait_floor'], "RecoveryWaitBelowFloor")


def acceptance_trust(d):
    """The acceptance cases carry no trust block: they use the one pinned key, tenant and domain of the
    directory cases, with no generation knowledge."""
    path = os.path.join(d, 'verify-directory.json')
    cases = json.load(open(path))['cases'] if os.path.exists(path) else []
    found = {json.dumps(dict(c['trust'], generations=[]), sort_keys=True) for c in cases}
    return json.loads(found.pop()) if len(found) == 1 else None


def v_acceptance(c):
    trust, keeper = c['trust'], c['keeper_key_hex']
    submission = c['kind'] == 'submission'
    assert submission or c['kind'] == 'added-lock', c['kind']
    if submission:
        eb = H(c['envelope_hex'])
        env = wrap("Decode", decode, eb, 3, PARSE_ONLY)['fields']
        core_b, lock_bs = env['core'], env['locks']
    else:
        core_b, lock_bs = H(c['core_hex']), [H(c['lock_hex'])]
    crc = decode(core_b, 1)
    core, cd = crc['fields'], digest(core_b, crc)
    locks = [(b, decode(b, 2)) for b in lock_bs]

    def directory(src):
        """(directory fields, certificate fields), accepted under its own mailbox."""
        cert_b, b = H(src['certificate_hex']), H(src['directory_hex'])
        own = decode(b, 14)['fields']['mailbox']
        f = judge_directory(cert_b, b, trust, own, ACCEPTANCE_NOW, None)
        return f, decode(cert_b, 8)['fields']

    readers, readers_cert = directory(c['readers'])
    src = c['sender']

    def destination():
        need(readers['mailbox'] == core['mailbox'] and core['tenant'] == readers_cert['tenant']
             and core['domain'] == readers_cert['domain'], "OtherDirectory")

    def by_sender(b, rc, retiring_ok):
        """Returns the device entry when the sender is a device."""
        if src['from'] == 'supervisor':
            need(core['sender'] == H(src['principal_hex']) and core['class'] == 2, "NotSupervision")
            cert = judge_certificate(H(src['certificate_hex']), trust, core['mailbox'], ACCEPTANCE_NOW, None)
            key, dev = cert['working_key'], None
            need(sha(key) == rc['signer'], "UnknownKey")
        else:
            if src['from'] == 'directory':
                f, cert = directory(src)
                need(f['mailbox'] == H(src['home_hex']), "OtherHome")
                need(src['supervisor_hex'] is None or core['sender'] != H(src['supervisor_hex']),
                     "SupervisorKeyOnly")
                entries, home_cert = f['entries'], cert
            else:
                assert src['from'] == 'roster', src['from']
                held_roster = decode(H(src['roster_hex']), 10)['fields']
                need(core['sender'] != held_roster['supervisor'], "SupervisorKeyOnly")
                entries = held_roster['devices']
            mine = [e for e in entries
                    if e['principal'] == core['sender'] and sha(e['signing_key']) == rc['signer']]
            need(mine, "UnknownKey")
            need(retiring_ok or all(e.get('key_state') != 2 for e in mine), "RetiringKey")
            key, dev = mine[0]['signing_key'], mine[0] if src['from'] == 'roster' else None
        wrap("Signature", check_sig, key, b, rc)
        if src['from'] == 'directory':
            need(core['tenant'] == home_cert['tenant'], "OtherTenant")
            need(core['domain'] == home_cert['domain'], "OtherDomain")
        return dev

    def sender_of_core():
        dev = by_sender(core_b, crc, False)
        if dev:  # send: command calls and casts; task: task casts; answer: replies to a question
            right = {(3, 1): 0, (3, 2): 0, (4, 2): 1, (5, 3): 2}.get((core['class'], core['kind']))
            need(right is not None and dev['rights'] & (1 << right), "NoRight")

    part = core['result'] is not None and core['result']['number'] > 0
    if submission:
        wrap("Sender", sender_of_core)
        assert c['admission'] in ('pass', 'refuse'), c['admission']
        need(c['admission'] == 'pass', 'Admission("refused")')
        destination()
        need(len(env['ct']) == core['padded'] + 16, "Envelope(CiphertextLength)")
    if not submission:
        destination()
    need(not (part and locks), "Envelope(LocksOnAPart)")

    retiring_ok = not submission and c['retiring_signer_allowed']
    for b, rc in locks:  # spec gap: signature then core digest, lock by lock
        if rc['fields']['lock_signer'] == 1:
            wrap("LockSender", by_sender, b, rc, retiring_ok)
        else:
            need(keeper is not None, "LockKeeper(None)")
            try:
                check_sig(H(keeper), b, rc)
            except Err as e:
                raise Err("LockKeeper(Some(%s))" % e)
        need(rc['fields']['core_digest'] == cd, "Envelope(LockForOtherCore)")
    fields = [rc['fields'] for _, rc in locks]
    callers = [(H(x['principal_hex']), x['role']) for x in c['permit_callers']]
    try:
        check_listed(core, fields, callers, c['no_standby_at_acceptance'])
    except Err as e:
        raise Err("Envelope(%s)" % camel(e))
    plan_keys = {(H(k['principal_hex']), k['role'], H(k['key_id_hex'])) for k in c['plan_keys']}
    roster = decode(H(c['roster_hex']), 10)['fields'] if c['roster_hex'] else None
    for lk in fields:
        why = new_lock_reason(lk, readers, plan_keys, roster)
        need(why is None, "LockKey(%s)" % camel(why))
    if not submission:
        return
    have = {(lk['principal'], lk['role']) for lk in fields}
    listed = {(x['principal'], x['role']) for x in core['readers']}
    need(part or listed <= have, "Envelope(MissingReaderLock)")
    # for a reply the permit's reader set, investigators included, replaces the derivation check
    derived = callers if core['kind'] == 3 else [(H(x['principal_hex']), x['role']) for x in c['required_readers']]
    need(listed == set(derived), "ReaderSet")
    need(sha(env['nonce'] + env['ct'] + env['kc']) == core['commitment'], "Envelope(CommitmentMismatch)")


def camel(s):
    return ''.join(w.title() for w in str(s).split('-'))


VERIFY = dict(signature=v_signature, certificate=v_certificate, chain=v_chain, directory=v_directory,
              roster=v_roster, acceptance=v_acceptance)


def check_verify(d, miss):
    counts = {}
    for name, run in VERIFY.items():
        path = os.path.join(d, 'verify-%s.json' % name)
        cases = json.load(open(path))['cases'] if os.path.exists(path) else []
        counts[name] = len(cases)
        if not cases:
            miss("verify-%s.json missing or empty" % name)
        if name == 'acceptance':
            trust = acceptance_trust(d)
            if trust is None:
                miss("verify-acceptance: no single trust to judge under")
                continue
            cases = [dict(c, trust=trust) for c in cases]
        for i, c in enumerate(cases):
            try:
                run(c)
                got = "accept"
            except Err as e:
                got = str(e)
            if got != c['verdict']:
                miss("verify-%s[%d] (%s): got %s, fixture %s" % (name, i, c['why'], got, c['verdict']))
    return counts


# -------------------------------------------------------------------- main
def main():
    verbose = '--verbose' in sys.argv
    d = [a for a in sys.argv[1:] if not a.startswith('--')][0]
    bad = 0

    def miss(msg):
        nonlocal bad
        bad += 1
        print("MISMATCH", msg)

    sf = os.path.join(d, 'signature-strictness.json')
    if os.path.exists(sf):
        for i, v in enumerate(json.load(open(sf))['invalid']):
            b, pub = bytes.fromhex(v['bytes_hex']), bytes.fromhex(v['public_key_hex'])
            try:
                rc = decode(b, 1)
            except Err as e:
                miss("strictness[%d] record does not decode: %s" % (i, e))
                continue
            if sha(pub) != rc['signer']:
                miss("strictness[%d] signer id != sha256(pubkey)" % i)
            if strict_verify(pub, rc['sig'], transcript(b, rc)):
                miss("strictness[%d] VERIFIED (%s)" % (i, v['why']))
    else:
        miss("signature-strictness.json missing")

    for ty, rd in sorted(REC.items()):
        fn = os.path.join(d, rd['name'].replace(' ', '-').replace('-(inside-a-body)', '') + '.json')
        if not os.path.exists(fn):
            miss("no fixture file for %s" % rd['name'])
            continue
        doc = json.load(open(fn))
        if doc.get('maximum_bytes') != rd['max']:
            miss("%s: spec maximum %s but fixture says %s" % (rd['name'], rd['max'], doc.get('maximum_bytes')))
        for i, v in enumerate(doc['valid']):
            tag = "%s valid[%d] %s" % (rd['name'], i, v.get('label', ''))
            b = bytes.fromhex(v['bytes_hex'])
            try:
                rc = decode(b, ty)
            except Err as e:
                miss("%s: refused: %s" % (tag, e))
                continue
            if encode(rc) != b:
                miss("%s: re-encode differs" % tag)
            if digest(b, rc).hex() != v['digest_hex']:
                miss("%s: digest differs" % tag)
            if rd['signed']:
                pub = bytes.fromhex(v['public_key_hex'])
                if transcript(b, rc).hex() != v['transcript_hex']:
                    miss("%s: transcript differs" % tag)
                if sha(pub) != rc['signer']:
                    miss("%s: signer id != sha256(pubkey)" % tag)
                if not strict_verify(pub, rc['sig'], bytes.fromhex(v['transcript_hex'])):
                    miss("%s: signature fails strict verify" % tag)
        for i, v in enumerate(doc['invalid']):
            try:
                decode(bytes.fromhex(v['bytes_hex']), ty)
                miss("%s invalid[%d] ACCEPTED (%s)" % (rd['name'], i, v['why']))
            except Err:
                pass
    doc = json.load(open(os.path.join(d, 'body-plaintext.json')))
    for i, v in enumerate(doc['valid']):
        b = bytes.fromhex(v['bytes_hex'])
        try:
            if encode_body(decode_body(b)) != b:
                miss("body valid[%d] re-encode differs" % i)
        except Err as e:
            miss("body valid[%d] refused: %s" % (i, e))
    for i, v in enumerate(doc['invalid']):
        try:
            decode_body(bytes.fromhex(v['bytes_hex']))
            miss("body invalid[%d] ACCEPTED (%s)" % (i, v['why']))
        except Err:
            pass
    rf = os.path.join(d, 'result-part-consistency.json')
    if os.path.exists(rf):
        doc = json.load(open(rf))
        for i, v in enumerate(doc['valid']):
            if not part_consistent(bytes.fromhex(v['part_zero_hex']), bytes.fromhex(v['part_hex'])):
                miss("result-part valid[%d] refused (%s)" % (i, v.get('label', '')))
        for i, v in enumerate(doc['invalid']):
            if part_consistent(bytes.fromhex(v['part_zero_hex']), bytes.fromhex(v['part_hex'])):
                miss("result-part invalid[%d] ACCEPTED (%s)" % (i, v['why']))
    else:
        miss("result-part-consistency.json missing")
    ef = os.path.join(d, 'result-part-envelope.json')
    if os.path.exists(ef):
        doc = json.load(open(ef))
        for i, v in enumerate(doc['valid']):
            try:
                decode(bytes.fromhex(v['bytes_hex']), 3)
            except Err as e:
                miss("result-part-envelope valid[%d] refused: %s" % (i, e))
        for i, v in enumerate(doc['invalid']):
            try:
                decode(bytes.fromhex(v['bytes_hex']), 3)
                miss("result-part-envelope invalid[%d] ACCEPTED (%s)" % (i, v['why']))
            except Err:
                pass
    else:
        miss("result-part-envelope.json missing")
    tf = os.path.join(d, 'typed-request.json')
    if os.path.exists(tf):
        doc = json.load(open(tf))
        for i, v in enumerate(doc['valid']):
            b = bytes.fromhex(v['bytes_hex'])
            try:
                code, t, op = decode_typed_request(b)
                if typed_request_bytes(code, t, op) != b:
                    miss("typed valid[%d] re-encode differs" % i)
                if typed_request_digest(b).hex() != v['digest_hex']:
                    miss("typed valid[%d] digest differs" % i)
            except Err as e:
                miss("typed valid[%d] refused (%s): %s" % (i, v.get('label', ''), e))
        for i, v in enumerate(doc['invalid']):
            try:
                decode_typed_request(bytes.fromhex(v['bytes_hex']))
                miss("typed invalid[%d] ACCEPTED (%s)" % (i, v['why']))
            except Err:
                pass
        for i, v in enumerate(doc['operation_ids']):
            if operation_id(bytes.fromhex(v['box_identity_hex']),
                            bytes.fromhex(v['approval_identifier_hex'])).hex() != v['operation_id_hex']:
                miss("operation id [%d] differs" % i)
    else:
        miss("typed-request.json missing")
    ff = os.path.join(d, 'channel-frames.json')
    if os.path.exists(ff):
        doc = json.load(open(ff))
        for i, v in enumerate(doc['valid']):
            b = bytes.fromhex(v['bytes_hex'])
            try:
                if encode_frame(*decode_frame(b)) != b:
                    miss("frame valid[%d] re-encode differs" % i)
            except Err as e:
                miss("frame valid[%d] refused (%s): %s" % (i, v.get('label', ''), e))
        for i, v in enumerate(doc['invalid']):
            try:
                decode_frame(bytes.fromhex(v['bytes_hex']))
                miss("frame invalid[%d] ACCEPTED (%s)" % (i, v['why']))
            except Err:
                pass
    else:
        miss("channel-frames.json missing")
    for name, check in (('contexts.json', check_contexts), ('lock-acceptance.json', check_lock_acceptance)):
        path = os.path.join(d, name)
        if not os.path.exists(path):
            miss(name + " missing")
            continue
        counts = check(json.load(open(path)), miss)
        if verbose and counts:
            print(name, "cases:", counts)
    counts = check_verify(d, miss)
    if verbose:
        print("verify cases:", counts)
    st = self_test()
    for k, ok in st.items():
        if not ok:
            miss("self-test failed: " + k)
    if verbose:
        print("self-tests:", json.dumps(st, indent=1))
    print("mailbox_v3 second implementation: %d mismatches" % bad)
    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    main()
