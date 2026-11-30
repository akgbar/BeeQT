import { Actor, HttpAgent } from '@dfinity/agent';
import { IDL } from '@dfinity/candid';
import type { Principal } from '@dfinity/principal';
import { loadKeys } from './keystore';

export type Result<T> = { ok: T } | { err: string };

export type Member = {
  principal: Principal;
  email: string;
  name: string;
  isAdmin: boolean;
  active: boolean;
  pubKey: string;
  joinedAt: bigint;
  lastSeen: bigint;
};
export type Invite = {
  token: string;
  email: string;
  isAdmin: boolean;
  createdBy: string;
  createdAt: bigint;
  expiresAt: bigint;
};
export type Message = {
  id: bigint;
  conv: string;
  from: Principal;
  epoch: bigint;
  iv: string;
  data: string;
  time: bigint;
};
export type Group = {
  id: bigint;
  name: string;
  members: Principal[];
  epoch: bigint;
  createdBy: Principal;
  createdAt: bigint;
};
export type GroupKey = {
  group: bigint;
  epoch: bigint;
  member: Principal;
  by: Principal;
  iv: string;
  data: string;
};
export type WrappedKey = { member: Principal; iv: string; data: string };
export type Signal = { id: bigint; from: Principal; to: Principal; iv: string; data: string; time: bigint };
export type Info = { workspace: string; retentionDays: bigint; me: [] | [Member]; hasMembers: boolean };
export type Sync = {
  messages: Message[];
  signals: Signal[];
  groups: Group[];
  groupKeys: GroupKey[];
  now: bigint;
};

export interface Backend {
  info(): Promise<Info>;
  checkInvite(token: string): Promise<Result<{ email: string; workspace: string }>>;
  redeemInvite(token: string, name: string, pubKey: string): Promise<Result<Member>>;
  directory(): Promise<Result<Member[]>>;
  ping(): Promise<void>;
  setName(name: string): Promise<Result<null>>;
  send(conv: string, epoch: bigint, iv: string, data: string): Promise<Result<bigint>>;
  sync(sinceMsg: bigint, sinceSignal: bigint): Promise<Result<Sync>>;
  createGroup(name: string, list: Principal[], wrapped: WrappedKey[]): Promise<Result<bigint>>;
  updateGroup(id: bigint, name: string, list: Principal[], wrapped: WrappedKey[]): Promise<Result<bigint>>;
  signal(to: Principal, iv: string, data: string): Promise<Result<null>>;
  createInvite(email: string, isAdmin: boolean): Promise<Result<string>>;
  listInvites(): Promise<Result<Invite[]>>;
  cancelInvite(token: string): Promise<Result<null>>;
  setMemberActive(p: Principal, active: boolean): Promise<Result<null>>;
  setMemberAdmin(p: Principal, isAdmin: boolean): Promise<Result<null>>;
  removeMember(p: Principal): Promise<Result<null>>;
  setSettings(name: string, days: bigint): Promise<Result<null>>;
}

// Must match backend/main.mo
const idlFactory: IDL.InterfaceFactory = ({ IDL }) => {
  const R = (t: IDL.Type) => IDL.Variant({ ok: t, err: IDL.Text });
  const Member = IDL.Record({
    principal: IDL.Principal,
    email: IDL.Text,
    name: IDL.Text,
    isAdmin: IDL.Bool,
    active: IDL.Bool,
    pubKey: IDL.Text,
    joinedAt: IDL.Int,
    lastSeen: IDL.Int,
  });
  const Invite = IDL.Record({
    token: IDL.Text,
    email: IDL.Text,
    isAdmin: IDL.Bool,
    createdBy: IDL.Text,
    createdAt: IDL.Int,
    expiresAt: IDL.Int,
  });
  const Message = IDL.Record({
    id: IDL.Nat,
    conv: IDL.Text,
    from: IDL.Principal,
    epoch: IDL.Nat,
    iv: IDL.Text,
    data: IDL.Text,
    time: IDL.Int,
  });
  const Group = IDL.Record({
    id: IDL.Nat,
    name: IDL.Text,
    members: IDL.Vec(IDL.Principal),
    epoch: IDL.Nat,
    createdBy: IDL.Principal,
    createdAt: IDL.Int,
  });
  const GroupKey = IDL.Record({
    group: IDL.Nat,
    epoch: IDL.Nat,
    member: IDL.Principal,
    by: IDL.Principal,
    iv: IDL.Text,
    data: IDL.Text,
  });
  const WrappedKey = IDL.Record({ member: IDL.Principal, iv: IDL.Text, data: IDL.Text });
  const Signal = IDL.Record({
    id: IDL.Nat,
    from: IDL.Principal,
    to: IDL.Principal,
    iv: IDL.Text,
    data: IDL.Text,
    time: IDL.Int,
  });
  const Info = IDL.Record({
    workspace: IDL.Text,
    retentionDays: IDL.Nat,
    me: IDL.Opt(Member),
    hasMembers: IDL.Bool,
  });
  const Sync = IDL.Record({
    messages: IDL.Vec(Message),
    signals: IDL.Vec(Signal),
    groups: IDL.Vec(Group),
    groupKeys: IDL.Vec(GroupKey),
    now: IDL.Int,
  });
  const Unit = R(IDL.Null);
  return IDL.Service({
    bootstrap: IDL.Func([IDL.Text, IDL.Text], [R(IDL.Text)], []),
    info: IDL.Func([], [Info], ['query']),
    checkInvite: IDL.Func([IDL.Text], [R(IDL.Record({ email: IDL.Text, workspace: IDL.Text }))], ['query']),
    redeemInvite: IDL.Func([IDL.Text, IDL.Text, IDL.Text], [R(Member)], []),
    directory: IDL.Func([], [R(IDL.Vec(Member))], ['query']),
    ping: IDL.Func([], [], []),
    setName: IDL.Func([IDL.Text], [Unit], []),
    send: IDL.Func([IDL.Text, IDL.Nat, IDL.Text, IDL.Text], [R(IDL.Nat)], []),
    sync: IDL.Func([IDL.Nat, IDL.Nat], [R(Sync)], ['query']),
    createGroup: IDL.Func([IDL.Text, IDL.Vec(IDL.Principal), IDL.Vec(WrappedKey)], [R(IDL.Nat)], []),
    updateGroup: IDL.Func([IDL.Nat, IDL.Text, IDL.Vec(IDL.Principal), IDL.Vec(WrappedKey)], [R(IDL.Nat)], []),
    signal: IDL.Func([IDL.Principal, IDL.Text, IDL.Text], [Unit], []),
    createInvite: IDL.Func([IDL.Text, IDL.Bool], [R(IDL.Text)], []),
    listInvites: IDL.Func([], [R(IDL.Vec(Invite))], ['query']),
    cancelInvite: IDL.Func([IDL.Text], [Unit], []),
    setMemberActive: IDL.Func([IDL.Principal, IDL.Bool], [Unit], []),
    setMemberAdmin: IDL.Func([IDL.Principal, IDL.Bool], [Unit], []),
    removeMember: IDL.Func([IDL.Principal], [Unit], []),
    setSettings: IDL.Func([IDL.Text, IDL.Nat], [Unit], []),
  });
};

const isLocal = import.meta.env.DFX_NETWORK !== 'ic';
let actor: Promise<Backend> | null = null;

// Every call is signed by this browser's device key, so the canister
// knows which member is calling. No Internet Identity login needed.
export function backend(): Promise<Backend> {
  if (!actor) {
    actor = (async () => {
      const canisterId = import.meta.env.CANISTER_ID_BACKEND as string | undefined;
      if (!canisterId) throw new Error('CANISTER_ID_BACKEND missing - deploy the backend before building the frontend');
      const { identity } = await loadKeys();
      const agent = await HttpAgent.create({
        identity,
        host: isLocal ? 'http://localhost:4943' : 'https://icp-api.io',
        shouldFetchRootKey: isLocal,
      });
      return Actor.createActor<Backend>(idlFactory, { agent, canisterId });
    })();
  }
  return actor;
}

export function unwrap<T>(r: Result<T>): T {
  if ('err' in r) throw new Error(r.err);
  return r.ok;
}
