import { useCallback, useEffect, useState } from 'react';
import { backend, unwrap, type Invite, type Member } from './backend';

type Props = {
  me: Member;
  members: Member[];
  workspace: string;
  retentionDays: number;
  serverOffset: number;
  onChanged: () => void;
};

export const inviteLink = (token: string) => `${location.origin}${location.pathname}#invite=${token}`;

function mailto(email: string, workspace: string, link: string, from: string) {
  const subject = `You're invited to ${workspace} on BeeQT`;
  const body =
    `Hi,\n\n${from} invited you to the ${workspace} workspace on BeeQT, our private, end-to-end encrypted chat.\n\n` +
    `Open this link on the computer or phone you'll use (it works once and expires in 7 days):\n${link}\n\n` +
    `Your messages, calls and files are encrypted on your device. Nobody else, including the server, can read them.`;
  return `mailto:${encodeURIComponent(email)}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
}

const ago = (ns: bigint, offset: number) => {
  const ms = Date.now() + offset - Number(ns / 1_000_000n);
  if (ms < 120_000) return 'online';
  const m = Math.floor(ms / 60_000);
  if (m < 60) return `${m} min ago`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h} h ago`;
  return `${Math.floor(h / 24)} days ago`;
};

export default function Admin({ me, members, workspace, retentionDays, serverOffset, onChanged }: Props) {
  const [invites, setInvites] = useState<Invite[]>([]);
  const [email, setEmail] = useState('');
  const [asAdmin, setAsAdmin] = useState(false);
  const [created, setCreated] = useState<{ email: string; link: string } | null>(null);
  const [name, setName] = useState(workspace);
  const [days, setDays] = useState(String(retentionDays));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [note, setNote] = useState('');

  const loadInvites = useCallback(async () => {
    try {
      setInvites(unwrap(await (await backend()).listInvites()));
    } catch (e) {
      setError(String((e as Error).message ?? e));
    }
  }, []);

  useEffect(() => {
    loadInvites();
  }, [loadInvites]);

  const run = async (fn: () => Promise<unknown>, ok?: string) => {
    setBusy(true);
    setError('');
    setNote('');
    try {
      await fn();
      if (ok) setNote(ok);
      onChanged();
      await loadInvites();
    } catch (e) {
      setError(String((e as Error).message ?? e));
    } finally {
      setBusy(false);
    }
  };

  const invite = () =>
    run(async () => {
      const e = email.trim().toLowerCase();
      const token = unwrap(await (await backend()).createInvite(e, asAdmin));
      setCreated({ email: e, link: inviteLink(token) });
      setEmail('');
      setAsAdmin(false);
    });

  const copy = (t: string) => {
    navigator.clipboard?.writeText(t);
    setNote('Link copied');
  };

  const sorted = [...members].sort((a, b) => Number(b.active) - Number(a.active) || a.name.localeCompare(b.name));

  return (
    <div className="admin">
      <h1>Admin</h1>
      {error && <div className="error-bar" onClick={() => setError('')}>{error} <span>✕</span></div>}
      {note && <div className="note-bar" onClick={() => setNote('')}>{note}</div>}

      <section className="card">
        <h2>Add people</h2>
        <p className="muted">
          Enter their work email. You'll get a one-time invite link (valid 7 days) to email them. The link works once,
          on the device they open it with. No passwords needed.
        </p>
        <div className="row">
          <input
            type="email"
            placeholder="name@company.com"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && email && invite()}
          />
          <label className="check">
            <input type="checkbox" checked={asAdmin} onChange={(e) => setAsAdmin(e.target.checked)} /> Admin
          </label>
          <button className="primary" disabled={busy || !email.includes('@')} onClick={invite}>
            Create invite
          </button>
        </div>
        {created && (
          <div className="invite-box">
            <div>
              Invite for <b>{created.email}</b>
            </div>
            <code>{created.link}</code>
            <div className="row">
              <a className="btn primary" href={mailto(created.email, workspace, created.link, me.name)}>
                ✉️ Send by email
              </a>
              <button onClick={() => copy(created.link)}>Copy link</button>
            </div>
          </div>
        )}
      </section>

      <section className="card">
        <h2>Members ({members.filter((m) => m.active).length})</h2>
        <div className="table">
          {sorted.map((m) => {
            const id = m.principal.toText();
            const self = id === me.principal.toText();
            return (
              <div key={id} className={`tr ${m.active ? '' : 'inactive'}`}>
                <div className="td grow">
                  <b>{m.name}</b> {m.isAdmin && <span className="tag">admin</span>}
                  {!m.active && <span className="tag off">deactivated</span>}
                  <div className="muted small">
                    {m.email} · {ago(m.lastSeen, serverOffset)}
                  </div>
                </div>
                {!self && (
                  <div className="td actions">
                    <button
                      disabled={busy}
                      onClick={() => run(async () => unwrap(await (await backend()).setMemberAdmin(m.principal, !m.isAdmin)))}
                    >
                      {m.isAdmin ? 'Remove admin' : 'Make admin'}
                    </button>
                    <button
                      disabled={busy}
                      onClick={() => run(async () => unwrap(await (await backend()).setMemberActive(m.principal, !m.active)))}
                    >
                      {m.active ? 'Deactivate' : 'Reactivate'}
                    </button>
                    <button
                      disabled={busy}
                      title="Use when they get a new phone or computer. Their old device stops working."
                      onClick={() =>
                        run(async () => {
                          const token = unwrap(await (await backend()).createInvite(m.email, m.isAdmin));
                          setCreated({ email: m.email, link: inviteLink(token) });
                        })
                      }
                    >
                      New device link
                    </button>
                    <button
                      className="danger"
                      disabled={busy}
                      onClick={() =>
                        confirm(`Remove ${m.name} (${m.email}) from the workspace?`) &&
                        run(async () => unwrap(await (await backend()).removeMember(m.principal)), `${m.name} removed`)
                      }
                    >
                      Remove
                    </button>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>

      <section className="card">
        <h2>Pending invites ({invites.length})</h2>
        {invites.length === 0 && <p className="muted">None.</p>}
        <div className="table">
          {invites.map((i) => (
            <div key={i.token} className="tr">
              <div className="td grow">
                <b>{i.email}</b> {i.isAdmin && <span className="tag">admin</span>}
                <div className="muted small">
                  by {i.createdBy} · expires {new Date(Number(i.expiresAt / 1_000_000n)).toLocaleDateString()}
                </div>
              </div>
              <div className="td actions">
                <a className="btn" href={mailto(i.email, workspace, inviteLink(i.token), me.name)}>
                  Email again
                </a>
                <button onClick={() => copy(inviteLink(i.token))}>Copy link</button>
                <button
                  className="danger"
                  disabled={busy}
                  onClick={() => run(async () => unwrap(await (await backend()).cancelInvite(i.token)))}
                >
                  Cancel
                </button>
              </div>
            </div>
          ))}
        </div>
      </section>

      <section className="card">
        <h2>Workspace</h2>
        <div className="row">
          <label className="field">
            Name
            <input value={name} maxLength={60} onChange={(e) => setName(e.target.value)} />
          </label>
          <label className="field">
            Keep messages (days)
            <input value={days} inputMode="numeric" onChange={(e) => setDays(e.target.value.replace(/\D/g, ''))} />
          </label>
          <button
            className="primary"
            disabled={busy}
            onClick={() => run(async () => unwrap(await (await backend()).setSettings(name.trim(), BigInt(days || '0'))), 'Saved')}
          >
            Save
          </button>
        </div>
        <p className="muted small">
          Older encrypted messages are deleted automatically. Files, calls and video are never stored.
        </p>
      </section>
    </div>
  );
}
