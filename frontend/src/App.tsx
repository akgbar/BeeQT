import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { Principal } from '@dfinity/principal';
import './App.css';
import Admin from './Admin';
import { backend, unwrap, type Group, type Member } from './backend';
import {
  decryptBytes,
  decryptJson,
  decryptSignal,
  encryptBytes,
  encryptJson,
  encryptSignal,
  exportPublic,
  importGroupKey,
  newGroupKeyBytes,
  pairKey,
  safetyNumber,
} from './crypto';
import { loadKeys } from './keystore';
import { RtcHub, type CallState, type FileMeta, type SignalBody } from './rtc';

// ---------- types ----------

type Envelope = { t: 'text'; body: string } | { t: 'file'; name: string; size: number; mime: string };

type Item = { id: string; from: string; time: number; env: Envelope | null };

type Transfer = {
  sid: string;
  conv: string;
  peer: string;
  dir: 'in' | 'out';
  meta: FileMeta;
  status: 'offer' | 'waiting' | 'moving' | 'done' | 'failed';
  done: number;
  url?: string;
  note?: string;
};

type Boot =
  | { k: 'loading' }
  | { k: 'invite'; token: string; email: string; workspace: string }
  | { k: 'outsider'; workspace: string; reason?: string }
  | { k: 'member'; me: Member; workspace: string; retentionDays: number };

// ---------- helpers ----------

const POLL_MS = 1500;
const dmConv = (a: string, b: string) => 'd:' + [a, b].sort().join('|');
const dmPeer = (conv: string, me: string) => conv.slice(2).split('|').find((p) => p !== me) ?? '';
const fmtSize = (n: number) =>
  n < 1024 ? `${n} B` : n < 1 << 20 ? `${(n / 1024).toFixed(0)} KB` : n < 1 << 30 ? `${(n / (1 << 20)).toFixed(1)} MB` : `${(n / (1 << 30)).toFixed(2)} GB`;
const fmtTime = (ms: number) => {
  const d = new Date(ms);
  const today = new Date().toDateString() === d.toDateString();
  return today
    ? d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
    : d.toLocaleDateString([], { month: 'short', day: 'numeric' }) + ' ' + d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
};
const initials = (n: string) =>
  n
    .split(/\s+/)
    .map((w) => w[0])
    .join('')
    .slice(0, 2)
    .toUpperCase() || '?';
const errText = (e: unknown) => String((e as Error)?.message ?? e);

// ---------- root ----------

export default function App() {
  const [boot, setBoot] = useState<Boot>({ k: 'loading' });

  const start = useCallback(async () => {
    try {
      const b = await backend();
      const token = new URLSearchParams(location.hash.slice(1)).get('invite');
      const info = await b.info();
      if (info.me.length && info.me[0].active) {
        if (token) history.replaceState(null, '', location.pathname);
        setBoot({ k: 'member', me: info.me[0], workspace: info.workspace, retentionDays: Number(info.retentionDays) });
        return;
      }
      if (token) {
        const r = await b.checkInvite(token);
        if ('ok' in r) {
          setBoot({ k: 'invite', token, email: r.ok.email, workspace: r.ok.workspace });
          return;
        }
        setBoot({ k: 'outsider', workspace: info.workspace, reason: r.err });
        return;
      }
      setBoot({
        k: 'outsider',
        workspace: info.workspace,
        reason: info.me.length ? 'Your account was deactivated by an admin.' : undefined,
      });
    } catch (e) {
      setBoot({ k: 'outsider', workspace: 'BeeQT', reason: errText(e) });
    }
  }, []);

  useEffect(() => {
    start();
  }, [start]);

  if (boot.k === 'loading') return <Splash text="Opening BeeQT…" />;
  if (boot.k === 'invite') return <Join token={boot.token} email={boot.email} workspace={boot.workspace} onDone={start} />;
  if (boot.k === 'outsider')
    return (
      <Splash
        text={boot.reason ?? `This is the private ${boot.workspace} workspace.`}
        sub="To join, ask your admin to send you an invite link, then open it on this device."
      />
    );
  return <Workspace me={boot.me} workspace={boot.workspace} retentionDays={boot.retentionDays} onReload={start} />;
}

function Logo() {
  return (
    <div className="logo">
      <span className="hex">⬢</span>
      <span>
        Bee<b>QT</b>
      </span>
    </div>
  );
}

function Splash({ text, sub }: { text: string; sub?: string }) {
  return (
    <div className="splash">
      <Logo />
      <p>{text}</p>
      {sub && <p className="muted">{sub}</p>}
    </div>
  );
}

function Join({ token, email, workspace, onDone }: { token: string; email: string; workspace: string; onDone: () => void }) {
  const [name, setName] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const join = async () => {
    setBusy(true);
    setError('');
    try {
      const { ecdh } = await loadKeys();
      unwrap(await (await backend()).redeemInvite(token, name.trim(), await exportPublic(ecdh)));
      history.replaceState(null, '', location.pathname);
      onDone();
    } catch (e) {
      setError(errText(e));
      setBusy(false);
    }
  };

  return (
    <div className="splash">
      <Logo />
      <h2>Join {workspace}</h2>
      <p className="muted">
        You were invited as <b>{email}</b>
      </p>
      <input
        className="big-input"
        placeholder="Your name"
        value={name}
        maxLength={60}
        autoFocus
        onChange={(e) => setName(e.target.value)}
        onKeyDown={(e) => e.key === 'Enter' && name.trim() && join()}
      />
      <button className="primary big" disabled={busy || !name.trim()} onClick={join}>
        {busy ? 'Setting up your keys…' : 'Join'}
      </button>
      {error && <p className="error-text">{error}</p>}
      <p className="muted small">
        Your encryption keys are created on this device and never leave it. Use this same browser to sign in later.
      </p>
    </div>
  );
}

// ---------- workspace ----------

type Props = { me: Member; workspace: string; retentionDays: number; onReload: () => void };

function Workspace({ me: initialMe, workspace: initialWs, retentionDays: initialDays, onReload }: Props) {
  const myId = initialMe.principal.toText();

  const [me, setMe] = useState(initialMe);
  const [workspace, setWorkspace] = useState(initialWs);
  const [retentionDays, setRetentionDays] = useState(initialDays);
  const [members, setMembers] = useState<Map<string, Member>>(new Map());
  const [groups, setGroups] = useState<Group[]>([]);
  const [items, setItems] = useState<Map<string, Item[]>>(new Map());
  const [transfers, setTransfers] = useState<Map<string, Transfer>>(new Map());
  const [unread, setUnread] = useState<Map<string, number>>(new Map());
  const [active, setActive] = useState<string | null>(null);
  const [view, setView] = useState<'chat' | 'admin'>('chat');
  const [call, setCall] = useState<CallState | null>(null);
  const [toast, setToast] = useState('');
  const [filter, setFilter] = useState('');
  const [groupEditor, setGroupEditor] = useState<{ group?: Group } | null>(null);
  const [serverOffset, setServerOffset] = useState(0);

  // mutable engine state that the poll loop reads without re-rendering
  const eng = useRef({
    sinceMsg: 0n,
    sinceSignal: 0n,
    members: new Map<string, Member>(),
    groupKeys: new Map<string, CryptoKey>(),
    activeConv: null as string | null,
    polling: false,
  });
  const rtc = useRef<RtcHub | null>(null);

  const say = (t: string) => {
    setToast(t);
    setTimeout(() => setToast((x) => (x === t ? '' : x)), 5000);
  };

  // ---- directory ----
  const loadDirectory = useCallback(async () => {
    const b = await backend();
    const [dir, info] = await Promise.all([b.directory(), b.info()]);
    if ('err' in dir) {
      onReload(); // removed or deactivated
      return;
    }
    const m = new Map(dir.ok.map((x) => [x.principal.toText(), x]));
    eng.current.members = m;
    setMembers(m);
    setWorkspace(info.workspace);
    setRetentionDays(Number(info.retentionDays));
    if (info.me.length) setMe(info.me[0]);
  }, [onReload]);

  const keyFor = useCallback(async (peer: string) => {
    const m = eng.current.members.get(peer);
    if (!m) throw new Error('unknown member');
    return pairKey((await loadKeys()).ecdh, m.pubKey);
  }, []);

  // ---- WebRTC hub ----
  const transferConv = (peer: string) => dmConv(myId, peer);
  const patchTransfer = (sid: string, p: Partial<Transfer>) =>
    setTransfers((prev) => {
      const t = prev.get(sid);
      if (!t) return prev;
      const n = new Map(prev);
      n.set(sid, { ...t, ...p });
      return n;
    });

  if (!rtc.current) {
    rtc.current = new RtcHub({
      sendSignal: async (to, body) => {
        const { iv, data } = await encryptSignal(await keyFor(to), body);
        const { Principal } = await import('@dfinity/principal');
        unwrap(await (await backend()).signal(Principal.fromText(to), iv, data));
      },
      onIncomingFile: (from, sid, meta) => {
        const conv = transferConv(from);
        setTransfers((prev) => new Map(prev).set(sid, { sid, conv, peer: from, dir: 'in', meta, status: 'offer', done: 0 }));
        if (eng.current.activeConv !== conv) setUnread((u) => new Map(u).set(conv, (u.get(conv) ?? 0) + 1));
      },
      onFileProgress: (sid, done) => patchTransfer(sid, { done, status: 'moving' }),
      onFileReceived: (_from, sid, meta, blob) =>
        patchTransfer(sid, { status: 'done', done: meta.size, url: URL.createObjectURL(blob) }),
      onFileFinished: (sid, ok, note) => {
        setTransfers((prev) => {
          const t = prev.get(sid);
          if (!t) return prev;
          const n = new Map(prev);
          if (ok) {
            if (t.dir === 'out') n.delete(sid);
            else n.set(sid, { ...t, status: 'done', done: t.meta.size });
            if (t.dir === 'out') {
              // leave a note in the chat history (metadata only, the file itself is not stored)
              keyFor(t.peer)
                .then((k) => encryptJson(k, { t: 'file', ...t.meta } satisfies Envelope))
                .then(async ({ iv, data }) => (await backend()).send(t.conv, 0n, iv, data))
                .catch(() => {});
            }
          } else if (t.status !== 'done') n.set(sid, { ...t, status: 'failed', note });
          return n;
        });
      },
      onCall: (c, note) => {
        setCall(c);
        if (note) say(note);
      },
    });
  }

  // ---- sync loop ----
  const poll = useCallback(async () => {
    const e = eng.current;
    if (e.polling) return;
    e.polling = true;
    try {
      const b = await backend();
      const r = await b.sync(e.sinceMsg, e.sinceSignal);
      if ('err' in r) {
        onReload();
        return;
      }
      const s = r.ok;
      const serverNow = Number(s.now / 1_000_000n);
      setServerOffset(serverNow - Date.now());
      const { ecdh } = await loadKeys();

      // anyone we don't know yet? refresh the directory first
      const unknown = [...s.messages.map((m) => m.from), ...s.signals.map((x) => x.from), ...s.groupKeys.map((k) => k.by)].some(
        (p) => !e.members.has(p.toText()),
      );
      if (unknown) await loadDirectory();

      // groups and their keys
      setGroups(s.groups);
      for (const k of s.groupKeys) {
        const id = `${k.group}:${k.epoch}`;
        if (e.groupKeys.has(id)) continue;
        const by = e.members.get(k.by.toText());
        if (!by) continue;
        try {
          const raw = await decryptBytes(await pairKey(ecdh, by.pubKey), k.iv, k.data);
          e.groupKeys.set(id, await importGroupKey(raw));
        } catch {
          /* not decryptable (e.g. sender changed devices) */
        }
      }

      // messages
      if (s.messages.length) {
        const add = new Map<string, Item[]>();
        for (const m of s.messages) {
          const from = m.from.toText();
          const isDm = m.conv.startsWith('d:');
          const conv = isDm ? dmConv(...(m.conv.slice(2).split('|') as [string, string])) : m.conv;
          let env: Envelope | null = null;
          try {
            let key: CryptoKey | undefined;
            if (isDm) {
              const peer = e.members.get(dmPeer(conv, myId));
              if (peer) key = await pairKey(ecdh, peer.pubKey);
            } else key = e.groupKeys.get(`${conv.slice(2)}:${m.epoch}`);
            if (key) env = await decryptJson<Envelope>(key, m.iv, m.data);
          } catch {
            env = null;
          }
          const list = add.get(conv) ?? [];
          list.push({ id: m.id.toString(), from, time: Number(m.time / 1_000_000n), env });
          add.set(conv, list);
          if (from !== myId && e.activeConv !== conv && e.sinceMsg > 0n) {
            setUnread((u) => new Map(u).set(conv, (u.get(conv) ?? 0) + 1));
          }
        }
        e.sinceMsg = s.messages[s.messages.length - 1].id + 1n;
        setItems((prev) => {
          const n = new Map(prev);
          for (const [conv, list] of add) n.set(conv, [...(n.get(conv) ?? []), ...list]);
          return n;
        });
      } else if (e.sinceMsg === 0n) {
        e.sinceMsg = 0n;
      }

      // WebRTC signals
      if (s.signals.length) {
        e.sinceSignal = s.signals[s.signals.length - 1].id + 1n;
        for (const sg of s.signals) {
          const from = sg.from.toText();
          const peer = e.members.get(from);
          if (!peer) continue;
          try {
            const body = await decryptSignal<SignalBody>(await pairKey(ecdh, peer.pubKey), sg.iv, sg.data);
            await rtc.current!.handle(from, body, serverNow - Number(sg.time / 1_000_000n));
          } catch {
            /* ignore tampered or stale signals */
          }
        }
      }
    } catch {
      // network hiccup: try again next tick
    } finally {
      e.polling = false;
    }
  }, [loadDirectory, myId, onReload]);

  useEffect(() => {
    let stop = false;
    (async () => {
      await loadDirectory().catch(() => {});
      if (!stop) poll();
    })();
    const t1 = setInterval(poll, POLL_MS);
    const t2 = setInterval(() => loadDirectory().catch(() => {}), 20_000);
    const ping = () => backend().then((b) => b.ping()).catch(() => {});
    ping();
    const t3 = setInterval(ping, 45_000);
    return () => {
      stop = true;
      clearInterval(t1);
      clearInterval(t2);
      clearInterval(t3);
    };
  }, [loadDirectory, poll]);

  useEffect(() => {
    eng.current.activeConv = active;
    if (active) setUnread((u) => (u.has(active) ? new Map([...u].filter(([k]) => k !== active)) : u));
  }, [active, items]);

  const totalUnread = [...unread.values()].reduce((a, b) => a + b, 0);
  useEffect(() => {
    document.title = (totalUnread ? `(${totalUnread}) ` : '') + `${workspace} · BeeQT`;
  }, [totalUnread, workspace]);

  // ---- actions ----
  const sendText = async (conv: string, body: string) => {
    let key: CryptoKey | undefined;
    let epoch = 0n;
    if (conv.startsWith('d:')) key = await keyFor(dmPeer(conv, myId));
    else {
      const g = groups.find((x) => `g:${x.id}` === conv);
      if (!g) throw new Error('group not found');
      epoch = g.epoch;
      key = eng.current.groupKeys.get(`${g.id}:${g.epoch}`);
      if (!key) throw new Error('Group key not available yet, try again in a moment');
    }
    const { iv, data } = await encryptJson(key, { t: 'text', body } satisfies Envelope);
    unwrap(await (await backend()).send(conv, epoch, iv, data));
    poll();
  };

  const sendFile = async (peer: string, file: File) => {
    const conv = transferConv(peer);
    const meta: FileMeta = { name: file.name, size: file.size, mime: file.type || 'application/octet-stream' };
    try {
      const sid = await rtc.current!.sendFile(peer, file);
      setTransfers((prev) => {
        const n = new Map(prev);
        const t = n.get(sid);
        n.set(sid, { sid, conv, peer, dir: 'out', meta, status: t?.status ?? 'waiting', done: t?.done ?? 0, note: t?.note });
        return n;
      });
    } catch (e) {
      say(errText(e));
    }
  };

  const saveGroup = async (name: string, list: string[], group?: Group) => {
    const { ecdh } = await loadKeys();
    const raw = newGroupKeyBytes();
    const { Principal } = await import('@dfinity/principal');
    const people = list.filter((p) => eng.current.members.get(p)?.active);
    const wrapped = await Promise.all(
      people.map(async (p) => {
        const { iv, data } = await encryptBytes(await pairKey(ecdh, eng.current.members.get(p)!.pubKey), raw);
        return { member: Principal.fromText(p), iv, data };
      }),
    );
    const principals = people.map((p) => Principal.fromText(p));
    const b = await backend();
    if (group) {
      unwrap(await b.updateGroup(group.id, name, principals, wrapped));
      if (!people.includes(myId)) setActive(null);
    } else {
      const id = unwrap(await b.createGroup(name, principals, wrapped));
      setActive(`g:${id}`);
    }
    poll();
  };

  // ---- derived ----
  const people = useMemo(
    () =>
      [...members.values()]
        .filter((m) => m.active && m.principal.toText() !== myId)
        .filter((m) => !filter || (m.name + ' ' + m.email).toLowerCase().includes(filter.toLowerCase()))
        .sort((a, b) => a.name.localeCompare(b.name)),
    [members, myId, filter],
  );
  const shownGroups = groups.filter((g) => !filter || g.name.toLowerCase().includes(filter.toLowerCase()));
  const online = (m?: Member) => !!m && Date.now() + serverOffset - Number(m.lastSeen / 1_000_000n) < 120_000;
  const lastText = (conv: string) => {
    const l = items.get(conv)?.at(-1);
    if (!l?.env) return '';
    return l.env.t === 'text' ? l.env.body : `📎 ${l.env.name}`;
  };

  const activeGroup = active?.startsWith('g:') ? groups.find((g) => `g:${g.id}` === active) : undefined;
  const activePeer = active?.startsWith('d:') ? members.get(dmPeer(active, myId)) : undefined;
  const callPeer = call ? members.get(call.peer) : undefined;

  return (
    <div className={`app ${active && view === 'chat' ? 'has-active' : ''}`}>
      <header className="topbar">
        <Logo />
        <div className="ws-name">{workspace}</div>
        <div className="top-actions">
          {me.isAdmin && (
            <button className={view === 'admin' ? 'primary' : ''} onClick={() => setView(view === 'admin' ? 'chat' : 'admin')}>
              {view === 'admin' ? 'Back to chat' : '⚙︎ Admin'}
            </button>
          )}
          <div className="me" title={me.email}>
            <span className="avatar small">{initials(me.name)}</span>
          </div>
        </div>
      </header>

      {toast && (
        <div className="toast" onClick={() => setToast('')}>
          {toast}
        </div>
      )}

      {view === 'admin' && me.isAdmin ? (
        <div className="admin-wrap">
          <Admin
            me={me}
            members={[...members.values()]}
            workspace={workspace}
            retentionDays={retentionDays}
            serverOffset={serverOffset}
            onChanged={() => loadDirectory().catch(() => {})}
          />
        </div>
      ) : (
        <div className="main">
          <aside className="sidebar">
            <input className="search" placeholder="Search people and groups" value={filter} onChange={(e) => setFilter(e.target.value)} />
            <div className="section-head">
              <span>Groups</span>
              <button className="link" onClick={() => setGroupEditor({})}>
                ＋ New
              </button>
            </div>
            {shownGroups.length === 0 && <div className="muted small pad">No groups yet.</div>}
            {shownGroups.map((g) => {
              const conv = `g:${g.id}`;
              return (
                <button key={conv} className={`chat-item ${active === conv ? 'active' : ''}`} onClick={() => setActive(conv)}>
                  <span className="avatar group">#</span>
                  <span className="chat-info">
                    <span className="chat-name">{g.name}</span>
                    <span className="chat-preview">{lastText(conv) || `${g.members.length} members`}</span>
                  </span>
                  {!!unread.get(conv) && <span className="badge">{unread.get(conv)}</span>}
                </button>
              );
            })}
            <div className="section-head">
              <span>People</span>
            </div>
            {people.length === 0 && (
              <div className="muted small pad">{me.isAdmin ? 'Invite your team from ⚙︎ Admin.' : 'Nobody else here yet.'}</div>
            )}
            {people.map((m) => {
              const id = m.principal.toText();
              const conv = dmConv(myId, id);
              return (
                <button key={id} className={`chat-item ${active === conv ? 'active' : ''}`} onClick={() => setActive(conv)}>
                  <span className="avatar">
                    {initials(m.name)}
                    {online(m) && <i className="dot" />}
                  </span>
                  <span className="chat-info">
                    <span className="chat-name">{m.name}</span>
                    <span className="chat-preview">{lastText(conv) || m.email}</span>
                  </span>
                  {!!unread.get(conv) && <span className="badge">{unread.get(conv)}</span>}
                </button>
              );
            })}
          </aside>

          <section className="chat">
            {!active && (
              <div className="empty">
                <div className="big-hex">⬢</div>
                <h2>{workspace}</h2>
                <p className="muted">Pick a person or group. Everything here is end-to-end encrypted.</p>
                <p className="muted small">
                  Messages are kept {retentionDays} days. Files and calls go directly between devices and are never stored.
                </p>
              </div>
            )}
            {active && (activePeer || activeGroup) && (
              <Conversation
                key={active}
                conv={active}
                myId={myId}
                myPub={me.pubKey}
                peer={activePeer}
                group={activeGroup}
                peerOnline={online(activePeer)}
                members={members}
                items={items.get(active) ?? []}
                transfers={[...transfers.values()].filter((t) => t.conv === active)}
                inCall={!!call}
                onBack={() => setActive(null)}
                onSend={(t) => sendText(active, t)}
                onFile={(f) => activePeer && sendFile(activePeer.principal.toText(), f)}
                onCall={(media) =>
                  activePeer && rtc.current!.startCall(activePeer.principal.toText(), media).catch((e) => say(errText(e)))
                }
                onAccept={(sid) => {
                  patchTransfer(sid, { status: 'waiting' });
                  rtc.current!.acceptFile(sid).catch((e) => say(errText(e)));
                }}
                onDecline={(sid) => {
                  patchTransfer(sid, { status: 'failed', note: 'Declined' });
                  rtc.current!.declineFile(sid);
                }}
                onCancel={(sid) => rtc.current!.cancelFile(sid)}
                onEditGroup={() => activeGroup && setGroupEditor({ group: activeGroup })}
                onError={say}
              />
            )}
          </section>
        </div>
      )}

      {call && <CallWindow call={call} name={callPeer?.name ?? 'Someone'} hub={rtc.current!} />}

      {groupEditor && (
        <GroupEditor
          group={groupEditor.group}
          me={me}
          members={[...members.values()].filter((m) => m.active)}
          onClose={() => setGroupEditor(null)}
          onSave={async (name, list) => {
            await saveGroup(name, list, groupEditor.group);
            setGroupEditor(null);
          }}
        />
      )}
    </div>
  );
}

// ---------- conversation ----------

type ConvProps = {
  conv: string;
  myId: string;
  myPub: string;
  peer?: Member;
  group?: Group;
  peerOnline: boolean;
  members: Map<string, Member>;
  items: Item[];
  transfers: Transfer[];
  inCall: boolean;
  onBack(): void;
  onSend(text: string): Promise<void>;
  onFile(f: File): void;
  onCall(media: 'audio' | 'video'): void;
  onAccept(sid: string): void;
  onDecline(sid: string): void;
  onCancel(sid: string): void;
  onEditGroup(): void;
  onError(t: string): void;
};

function Conversation(p: ConvProps) {
  const [text, setText] = useState('');
  const [sending, setSending] = useState(false);
  const [safety, setSafety] = useState('');
  const bottom = useRef<HTMLDivElement>(null);
  const fileInput = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (p.peer) safetyNumber(p.myPub, p.peer.pubKey).then(setSafety);
  }, [p.peer, p.myPub]);

  useEffect(() => {
    bottom.current?.scrollIntoView({ behavior: 'smooth' });
  }, [p.items.length, p.transfers.length]);

  const send = async () => {
    const t = text.trim();
    if (!t || sending) return;
    setSending(true);
    setText('');
    try {
      await p.onSend(t);
    } catch (e) {
      setText(t);
      p.onError(errText(e));
    } finally {
      setSending(false);
    }
  };

  const nameOf = (id: string) => (id === p.myId ? 'You' : p.members.get(id)?.name ?? 'Former member');

  return (
    <>
      <div className="chat-header">
        <button className="back" onClick={p.onBack}>
          ‹
        </button>
        {p.peer ? (
          <>
            <span className="avatar">
              {initials(p.peer.name)}
              {p.peerOnline && <i className="dot" />}
            </span>
            <div className="who">
              <div className="chat-name">{p.peer.name}</div>
              <div
                className="muted small safety"
                title="Safety number. Compare it with this person (in person or on a call). If it matches, nobody is in the middle."
              >
                🔒 {safety}
              </div>
            </div>
            <div className="header-actions">
              <button title="Voice call" disabled={p.inCall} onClick={() => p.onCall('audio')}>
                📞
              </button>
              <button title="Video call" disabled={p.inCall} onClick={() => p.onCall('video')}>
                🎥
              </button>
            </div>
          </>
        ) : (
          <>
            <span className="avatar group">#</span>
            <div className="who">
              <div className="chat-name">{p.group!.name}</div>
              <div className="muted small">
                {p.group!.members.map((m) => nameOf(m.toText())).join(', ')}
              </div>
            </div>
            <div className="header-actions">
              <button onClick={p.onEditGroup}>Members</button>
            </div>
          </>
        )}
      </div>

      <div className="messages">
        {p.items.length === 0 && p.transfers.length === 0 && (
          <p className="muted center">
            {p.peer ? 'Say hi. Compare the 🔒 number with them once to be sure nobody is in the middle.' : 'No messages yet.'}
          </p>
        )}
        {p.items.map((m) => {
          const mine = m.from === p.myId;
          const fileEnv = m.env?.t === 'file' ? m.env : null;
          if (
            fileEnv &&
            p.transfers.some((t) => t.dir === 'in' && t.status === 'done' && t.meta.name === fileEnv.name && t.meta.size === fileEnv.size)
          )
            return null;
          return (
            <div key={m.id} className={`msg ${mine ? 'me' : 'them'}`}>
              {!mine && p.group && <div className="msg-author">{nameOf(m.from)}</div>}
              <div className="bubble">
                {!m.env ? (
                  <i className="muted">🔒 Can't decrypt this message on this device</i>
                ) : m.env.t === 'text' ? (
                  m.env.body
                ) : (
                  <span>
                    📎 {m.env.name} <span className="muted">· {fmtSize(m.env.size)} · sent directly</span>
                  </span>
                )}
              </div>
              <div className="msg-time">{fmtTime(m.time)}</div>
            </div>
          );
        })}
        {p.transfers.map((t) => (
          <TransferCard key={t.sid} t={t} onAccept={p.onAccept} onDecline={p.onDecline} onCancel={p.onCancel} />
        ))}
        <div ref={bottom} />
      </div>

      <div className="composer">
        {p.peer && (
          <>
            <button
              className="attach"
              title={p.peerOnline ? 'Send a file directly' : 'They need to be online to receive files'}
              onClick={() => fileInput.current?.click()}
            >
              📎
            </button>
            <input
              ref={fileInput}
              type="file"
              hidden
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) p.onFile(f);
                e.target.value = '';
              }}
            />
          </>
        )}
        <textarea
          rows={1}
          placeholder="Encrypted message"
          value={text}
          maxLength={6000}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && !e.shiftKey) {
              e.preventDefault();
              send();
            }
          }}
        />
        <button className="primary" disabled={!text.trim() || sending} onClick={send}>
          Send
        </button>
      </div>
    </>
  );
}

function TransferCard({
  t,
  onAccept,
  onDecline,
  onCancel,
}: {
  t: Transfer;
  onAccept(s: string): void;
  onDecline(s: string): void;
  onCancel(s: string): void;
}) {
  const pct = t.meta.size ? Math.round((t.done / t.meta.size) * 100) : 100;
  const isImage = t.meta.mime.startsWith('image/');
  return (
    <div className={`msg ${t.dir === 'out' ? 'me' : 'them'}`}>
      <div className="bubble transfer">
        <div>
          📎 <b>{t.meta.name}</b> <span className="muted">· {fmtSize(t.meta.size)}</span>
        </div>
        {t.status === 'offer' && (
          <div className="row">
            <span className="muted small">Wants to send you this file directly.</span>
            <button className="primary" onClick={() => onAccept(t.sid)}>
              Accept
            </button>
            <button onClick={() => onDecline(t.sid)}>Decline</button>
          </div>
        )}
        {t.status === 'waiting' && (
          <div className="row">
            <span className="muted small">{t.dir === 'out' ? 'Waiting for them to accept…' : 'Connecting…'}</span>
            {t.dir === 'out' && <button onClick={() => onCancel(t.sid)}>Cancel</button>}
          </div>
        )}
        {t.status === 'moving' && (
          <div className="progress">
            <div style={{ width: `${pct}%` }} />
            <span>{pct}%</span>
          </div>
        )}
        {t.status === 'done' && t.url && (
          <>
            {isImage && <img className="preview" src={t.url} alt={t.meta.name} />}
            <a className="btn primary" href={t.url} download={t.meta.name}>
              Save file
            </a>
            <div className="muted small">Only on this device. Save it before closing the tab.</div>
          </>
        )}
        {t.status === 'done' && !t.url && <div className="muted small">✓ Delivered directly</div>}
        {t.status === 'failed' && <div className="error-text small">{t.note ?? 'Failed'}</div>}
      </div>
    </div>
  );
}

// ---------- calls ----------

function Video({ stream, muted, className }: { stream?: MediaStream; muted?: boolean; className?: string }) {
  const ref = useRef<HTMLVideoElement>(null);
  useEffect(() => {
    if (ref.current && stream && ref.current.srcObject !== stream) ref.current.srcObject = stream;
  }, [stream]);
  return <video ref={ref} className={className} autoPlay playsInline muted={muted} />;
}

function CallWindow({ call, name, hub }: { call: CallState; name: string; hub: RtcHub }) {
  const [, tick] = useState(0);
  useEffect(() => {
    const t = setInterval(() => tick((n) => n + 1), 1000);
    return () => clearInterval(t);
  }, []);
  const secs = call.startedAt ? Math.floor((Date.now() - call.startedAt) / 1000) : 0;
  const status =
    call.phase === 'ringing'
      ? `Incoming ${call.media === 'video' ? 'video' : 'voice'} call`
      : call.phase === 'calling'
        ? 'Calling…'
        : call.phase === 'connecting'
          ? 'Connecting…'
          : `${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, '0')} · encrypted, direct`;
  const video = call.media === 'video';

  return (
    <div className="call-overlay">
      <div className="call">
        {video && call.remote ? (
          <Video stream={call.remote} className="remote" />
        ) : (
          <div className="call-avatar">{initials(name)}</div>
        )}
        {!video && call.remote && <Video stream={call.remote} className="hidden" />}
        {video && call.local && <Video stream={call.local} muted className="local" />}
        <div className="call-info">
          <div className="call-name">{name}</div>
          <div className="muted">{status}</div>
        </div>
        <div className="call-buttons">
          {call.phase === 'ringing' ? (
            <>
              <button className="round accept" onClick={() => hub.acceptCall()}>
                {video ? '🎥' : '📞'}
              </button>
              <button className="round hang" onClick={() => hub.declineCall()}>
                ✕
              </button>
            </>
          ) : (
            <>
              <button className={`round ${call.muted ? 'on' : ''}`} onClick={() => hub.toggleMute()}>
                {call.muted ? '🔇' : '🎙️'}
              </button>
              {video && (
                <button className={`round ${call.camOff ? 'on' : ''}`} onClick={() => hub.toggleCamera()}>
                  {call.camOff ? '🚫' : '📷'}
                </button>
              )}
              <button className="round hang" onClick={() => hub.hangup()}>
                ✕
              </button>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

// ---------- groups ----------

function GroupEditor({
  group,
  me,
  members,
  onClose,
  onSave,
}: {
  group?: Group;
  me: Member;
  members: Member[];
  onClose(): void;
  onSave(name: string, list: string[]): Promise<void>;
}) {
  const myId = me.principal.toText();
  const [name, setName] = useState(group?.name ?? '');
  const [picked, setPicked] = useState<Set<string>>(
    new Set(group ? group.members.map((p: Principal) => p.toText()) : [myId]),
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const canRemoveOthers = !group || group.createdBy.toText() === myId || me.isAdmin;
  const original = new Set(group?.members.map((p) => p.toText()) ?? []);

  const toggle = (id: string) =>
    setPicked((s) => {
      const n = new Set(s);
      if (n.has(id)) n.delete(id);
      else n.add(id);
      return n;
    });

  const save = async (list: string[]) => {
    setBusy(true);
    setError('');
    try {
      await onSave(name.trim(), list);
    } catch (e) {
      setError(errText(e));
      setBusy(false);
    }
  };

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <h2>{group ? 'Group members' : 'New group'}</h2>
        <input placeholder="Group name" value={name} maxLength={60} onChange={(e) => setName(e.target.value)} autoFocus={!group} />
        <div className="pick-list">
          {members
            .sort((a, b) => a.name.localeCompare(b.name))
            .map((m) => {
              const id = m.principal.toText();
              const locked = id === myId || (!canRemoveOthers && original.has(id));
              return (
                <label key={id} className="pick">
                  <input type="checkbox" checked={picked.has(id)} disabled={locked} onChange={() => toggle(id)} />
                  <span>
                    {m.name} {id === myId && <span className="muted">(you)</span>}
                    <span className="muted small"> {m.email}</span>
                  </span>
                </label>
              );
            })}
        </div>
        <p className="muted small">Changing members creates a new group key, so people who leave can't read what comes next.</p>
        {error && <p className="error-text">{error}</p>}
        <div className="modal-buttons">
          {group && (
            <button
              className="danger"
              disabled={busy}
              onClick={() => confirm('Leave this group?') && save([...picked].filter((p) => p !== myId))}
            >
              Leave group
            </button>
          )}
          <span className="grow" />
          <button onClick={onClose}>Cancel</button>
          <button className="primary" disabled={busy || !name.trim() || picked.size < 2} onClick={() => save([...picked])}>
            {busy ? 'Encrypting…' : 'Save'}
          </button>
        </div>
      </div>
    </div>
  );
}
