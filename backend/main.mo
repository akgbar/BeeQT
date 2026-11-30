// BeeQT backend — private workspace messaging for one company.
//
// One canister = one company. An admin adds people by email: the invite
// link ties that email to the browser that opens it (a device key, no
// Internet Identity login). Every member's browser holds its own keys;
// this canister only ever stores public keys and ciphertext. Files, voice and video go
// browser-to-browser over WebRTC — they never touch this canister. The
// WebRTC handshake ("signals") passes through here encrypted end to end,
// so the canister cannot read or tamper with it.
//
// Unlike seQre, workspace state is persistent (members, groups, message
// history within the retention window survive upgrades).

import OrderedMap "mo:base/OrderedMap";
import Principal "mo:base/Principal";
import Text "mo:base/Text";
import Nat "mo:base/Nat";
import Nat8 "mo:base/Nat8";
import Char "mo:base/Char";
import Time "mo:base/Time";
import Random "mo:base/Random";
import Blob "mo:base/Blob";
import Iter "mo:base/Iter";
import Array "mo:base/Array";
import Buffer "mo:base/Buffer";
import Result "mo:base/Result";

persistent actor BeeQT {

  // ---------- public types ----------

  public type Member = {
    principal : Principal;
    email : Text;
    name : Text;
    isAdmin : Bool;
    active : Bool;
    pubKey : Text; // ECDH P-256 public key (base64, raw)
    joinedAt : Int;
    lastSeen : Int;
  };

  public type Invite = {
    token : Text;
    email : Text;
    isAdmin : Bool;
    createdBy : Text;
    createdAt : Int;
    expiresAt : Int;
  };

  public type Message = {
    id : Nat;
    conv : Text; // "d:<principal>|<principal>" or "g:<groupId>"
    from : Principal;
    epoch : Nat; // group key epoch (0 for direct messages)
    iv : Text;
    data : Text;
    time : Int;
  };

  public type Group = {
    id : Nat;
    name : Text;
    members : [Principal];
    epoch : Nat;
    createdBy : Principal;
    createdAt : Int;
  };

  // A group key, encrypted for one member with the pairwise key between
  // `by` and `member`.
  public type GroupKey = {
    group : Nat;
    epoch : Nat;
    member : Principal;
    by : Principal;
    iv : Text;
    data : Text;
  };

  public type WrappedKey = { member : Principal; iv : Text; data : Text };

  public type Signal = {
    id : Nat;
    from : Principal;
    to : Principal;
    iv : Text;
    data : Text;
    time : Int;
  };

  public type Info = {
    workspace : Text;
    retentionDays : Nat;
    me : ?Member;
    hasMembers : Bool;
  };

  public type Sync = {
    messages : [Message];
    signals : [Signal];
    groups : [Group];
    groupKeys : [GroupKey];
    now : Int;
  };

  // ---------- limits ----------

  transient let MINUTE : Int = 60_000_000_000;
  transient let DAY : Int = 24 * 60 * MINUTE;
  transient let INVITE_TTL : Int = 7 * DAY;
  transient let SIGNAL_TTL : Int = 2 * MINUTE;
  transient let MAX_DATA : Nat = 12_000; // base64 ciphertext length
  transient let MAX_SIGNAL : Nat = 32_000; // compressed SDP can be larger
  transient let MAX_KEY : Nat = 200;
  transient let MAX_NAME : Nat = 60;
  transient let MAX_GROUP : Nat = 300;
  transient let MAX_SYNC : Nat = 300; // messages per sync call
  transient let HEX : [Char] = Iter.toArray("0123456789abcdef".chars());

  // ---------- state (stable) ----------

  transient let pMap = OrderedMap.Make<Principal>(Principal.compare);
  transient let tMap = OrderedMap.Make<Text>(Text.compare);
  transient let nMap = OrderedMap.Make<Nat>(Nat.compare);

  var workspace : Text = "BeeQT";
  var retentionDays : Nat = 30;
  var members : OrderedMap.Map<Principal, Member> = pMap.empty();
  var byEmail : OrderedMap.Map<Text, Principal> = tMap.empty();
  var invites : OrderedMap.Map<Text, Invite> = tMap.empty();
  var messages : OrderedMap.Map<Nat, Message> = nMap.empty();
  var groups : OrderedMap.Map<Nat, Group> = nMap.empty();
  var groupKeys : OrderedMap.Map<Nat, [GroupKey]> = nMap.empty();
  var signals : OrderedMap.Map<Nat, Signal> = nMap.empty();
  var nextMsg : Nat = 0;
  var nextGroup : Nat = 0;
  var nextSignal : Nat = 0;

  // ---------- helpers ----------

  func lower(t : Text) : Text {
    Text.map(
      t,
      func(c : Char) : Char {
        if (c >= 'A' and c <= 'Z') Char.fromNat32(Char.toNat32(c) + 32) else c;
      },
    );
  };

  func normEmail(e : Text) : Text = lower(Text.trim(e, #char ' '));

  func validEmail(e : Text) : Bool {
    e.size() >= 3 and e.size() <= 254 and Text.contains(e, #char '@') and not Text.contains(e, #char ' ');
  };

  func toHex(bytes : [Nat8], len : Nat) : Text {
    var t = "";
    var i = 0;
    while (i < len) {
      let b = Nat8.toNat(bytes[i]);
      t #= Text.fromChar(HEX[b / 16]) # Text.fromChar(HEX[b % 16]);
      i += 1;
    };
    t;
  };

  func activeMember(p : Principal) : ?Member {
    switch (pMap.get(members, p)) {
      case (?m) { if (m.active) ?m else null };
      case null null;
    };
  };

  func requireMember(p : Principal) : Result.Result<Member, Text> {
    switch (activeMember(p)) {
      case (?m) #ok(m);
      case null #err("not a member of this workspace");
    };
  };

  func requireAdmin(p : Principal) : Result.Result<Member, Text> {
    switch (activeMember(p)) {
      case (?m) { if (m.isAdmin) #ok(m) else #err("admins only") };
      case null #err("admins only");
    };
  };

  func adminCount() : Nat {
    var n = 0;
    for (m in pMap.vals(members)) if (m.isAdmin and m.active) n += 1;
    n;
  };

  func inGroup(g : Group, p : Principal) : Bool {
    Array.find<Principal>(g.members, func(x) = x == p) != null;
  };

  // Can `p` post to / read conversation `conv`?
  func canUse(conv : Text, p : Principal) : Bool {
    if (Text.startsWith(conv, #text "d:")) {
      let me = Principal.toText(p);
      let parts = Iter.toArray(Text.split(Text.trimStart(conv, #text "d:"), #char '|'));
      if (parts.size() != 2) return false;
      return (parts[0] == me or parts[1] == me) and parts[0] != parts[1];
    };
    if (Text.startsWith(conv, #text "g:")) {
      switch (Nat.fromText(Text.trimStart(conv, #text "g:"))) {
        case (?id) {
          switch (nMap.get(groups, id)) {
            case (?g) inGroup(g, p);
            case null false;
          };
        };
        case null false;
      };
    } else false;
  };

  func cleanup() {
    let now = Time.now();
    let cutoff = now - retentionDays * DAY;
    // messages are in id order == time order
    label l loop {
      switch (nMap.minEntry(messages)) {
        case (?(id, m)) { if (m.time < cutoff) messages := nMap.delete(messages, id) else break l };
        case null break l;
      };
    };
    label s loop {
      switch (nMap.minEntry(signals)) {
        case (?(id, sg)) { if (now - sg.time > SIGNAL_TTL) signals := nMap.delete(signals, id) else break s };
        case null break s;
      };
    };
    invites := tMap.mapFilter<Invite, Invite>(invites, func(_, i) = if (i.expiresAt < now) null else ?i);
  };

  func newToken() : async Text {
    toHex(Blob.toArray(await Random.blob()), 16);
  };

  func makeInvite(email : Text, isAdmin : Bool, by : Text) : async Result.Result<Invite, Text> {
    let e = normEmail(email);
    if (not validEmail(e)) return #err("invalid email address");
    cleanup();
    // one open invite per email: replace older ones
    invites := tMap.mapFilter<Invite, Invite>(invites, func(_, i) = if (i.email == e) null else ?i);
    let token = await newToken();
    let now = Time.now();
    let inv : Invite = {
      token;
      email = e;
      isAdmin;
      createdBy = by;
      createdAt = now;
      expiresAt = now + INVITE_TTL;
    };
    invites := tMap.put(invites, token, inv);
    #ok(inv);
  };

  // ---------- setup ----------

  // Run once by the deployer (a canister controller) to invite the first admin:
  //   dfx canister call backend bootstrap '("boss@company.com", "Company Inc")' --network ic
  public shared ({ caller }) func bootstrap(email : Text, name : Text) : async Result.Result<Text, Text> {
    if (not Principal.isController(caller)) return #err("controllers only");
    if (name.size() > 0 and name.size() <= MAX_NAME) workspace := name;
    switch (await makeInvite(email, true, "deployer")) {
      case (#ok(i)) #ok(i.token);
      case (#err(e)) #err(e);
    };
  };

  public shared query ({ caller }) func info() : async Info {
    {
      workspace;
      retentionDays;
      me = pMap.get(members, caller);
      hasMembers = pMap.size(members) > 0;
    };
  };

  // What an invite link shows before it is redeemed.
  public query func checkInvite(token : Text) : async Result.Result<{ email : Text; workspace : Text }, Text> {
    switch (tMap.get(invites, token)) {
      case (?i) {
        if (i.expiresAt < Time.now()) #err("this invite has expired") else #ok({ email = i.email; workspace });
      };
      case null #err("invite not found or already used");
    };
  };

  // The browser's own device key becomes the member for the invited email.
  // Redeeming an invite for an email that already exists moves that member
  // to this new device (used for "new phone / lost laptop").
  public shared ({ caller }) func redeemInvite(token : Text, name : Text, pubKey : Text) : async Result.Result<Member, Text> {
    if (Principal.isAnonymous(caller)) return #err("anonymous identity");
    if (pubKey.size() == 0 or pubKey.size() > MAX_KEY) return #err("invalid key");
    let n = Text.trim(name, #char ' ');
    if (n.size() == 0 or n.size() > MAX_NAME) return #err("name must be 1-60 characters");
    let inv = switch (tMap.get(invites, token)) {
      case (?i) i;
      case null return #err("invite not found or already used");
    };
    if (inv.expiresAt < Time.now()) return #err("this invite has expired");
    if (pMap.get(members, caller) != null) return #err("this browser already belongs to a member");

    let now = Time.now();
    var joinedAt = now;
    switch (tMap.get(byEmail, inv.email)) {
      case (?old) {
        switch (pMap.get(members, old)) {
          case (?m) { joinedAt := m.joinedAt };
          case null {};
        };
        members := pMap.delete(members, old);
      };
      case null {};
    };
    let m : Member = {
      principal = caller;
      email = inv.email;
      name = n;
      isAdmin = inv.isAdmin;
      active = true;
      pubKey;
      joinedAt;
      lastSeen = now;
    };
    members := pMap.put(members, caller, m);
    byEmail := tMap.put(byEmail, inv.email, caller);
    invites := tMap.delete(invites, token);
    #ok(m);
  };

  // ---------- members ----------

  public shared query ({ caller }) func directory() : async Result.Result<[Member], Text> {
    switch (requireMember(caller)) {
      case (#err(e)) #err(e);
      case (#ok(_)) #ok(Iter.toArray(pMap.vals(members)));
    };
  };

  public shared ({ caller }) func ping() : async () {
    switch (activeMember(caller)) {
      case (?m) {
        members := pMap.put(members, caller, { m with lastSeen = Time.now() });
        cleanup();
      };
      case null {};
    };
  };

  public shared ({ caller }) func setName(name : Text) : async Result.Result<(), Text> {
    let m = switch (requireMember(caller)) { case (#ok(m)) m; case (#err(e)) return #err(e) };
    let n = Text.trim(name, #char ' ');
    if (n.size() == 0 or n.size() > MAX_NAME) return #err("name must be 1-60 characters");
    members := pMap.put(members, caller, { m with name = n });
    #ok;
  };

  // ---------- messages ----------

  public shared ({ caller }) func send(conv : Text, epoch : Nat, iv : Text, data : Text) : async Result.Result<Nat, Text> {
    switch (requireMember(caller)) { case (#err(e)) return #err(e); case _ {} };
    if (data.size() == 0 or data.size() > MAX_DATA or iv.size() > 64) return #err("invalid message");
    if (not canUse(conv, caller)) return #err("not allowed");
    if (Text.startsWith(conv, #text "d:")) {
      // the other side must be an active member too
      let parts = Iter.toArray(Text.split(Text.trimStart(conv, #text "d:"), #char '|'));
      for (p in parts.vals()) {
        if (activeMember(Principal.fromText(p)) == null) return #err("that person is no longer in the workspace");
      };
    };
    let id = nextMsg;
    nextMsg += 1;
    messages := nMap.put(messages, id, { id; conv; from = caller; epoch; iv; data; time = Time.now() });
    #ok(id);
  };

  // Polled by the browser. Queries are free for the caller.
  public shared query ({ caller }) func sync(sinceMsg : Nat, sinceSignal : Nat) : async Result.Result<Sync, Text> {
    switch (requireMember(caller)) { case (#err(e)) return #err(e); case _ {} };

    let myGroups = Buffer.Buffer<Group>(8);
    for (g in nMap.vals(groups)) if (inGroup(g, caller)) myGroups.add(g);

    // newest first until we reach `sinceMsg`, then reverse
    let out = Buffer.Buffer<Message>(16);
    label scan for ((id, m) in nMap.entriesRev(messages)) {
      if (id < sinceMsg) break scan;
      if (canUse(m.conv, caller)) out.add(m);
    };
    Buffer.reverse(out);
    let msgs = if (out.size() > MAX_SYNC) Buffer.toArray(Buffer.subBuffer(out, 0, MAX_SYNC)) else Buffer.toArray(out);

    let sigs = Buffer.Buffer<Signal>(4);
    for ((id, s) in nMap.entries(signals)) if (id >= sinceSignal and s.to == caller) sigs.add(s);

    let keys = Buffer.Buffer<GroupKey>(8);
    for (g in myGroups.vals()) {
      switch (nMap.get(groupKeys, g.id)) {
        case (?ks) { for (k in ks.vals()) if (k.member == caller) keys.add(k) };
        case null {};
      };
    };

    #ok({
      messages = msgs;
      signals = Buffer.toArray(sigs);
      groups = Buffer.toArray(myGroups);
      groupKeys = Buffer.toArray(keys);
      now = Time.now();
    });
  };

  // ---------- groups ----------

  func checkGroupInput(caller : Principal, name : Text, list : [Principal], wrapped : [WrappedKey]) : ?Text {
    if (name.size() == 0 or name.size() > MAX_NAME) return ?"group name must be 1-60 characters";
    if (list.size() == 0 or list.size() > MAX_GROUP) return ?"invalid member list";
    for (p in list.vals()) {
      if (activeMember(p) == null) return ?"everyone in the group must be an active member";
      if (Array.find<WrappedKey>(wrapped, func(w) = w.member == p) == null) return ?"missing key for a member";
    };
    if (wrapped.size() != list.size()) return ?"key list does not match members";
    for (w in wrapped.vals()) if (w.data.size() > 200 or w.iv.size() > 64) return ?"invalid key";
    ignore caller;
    null;
  };

  func storeKeys(id : Nat, epoch : Nat, by : Principal, wrapped : [WrappedKey]) {
    let old = switch (nMap.get(groupKeys, id)) { case (?k) k; case null [] };
    let add = Array.map<WrappedKey, GroupKey>(
      wrapped,
      func(w) = { group = id; epoch; member = w.member; by; iv = w.iv; data = w.data },
    );
    groupKeys := nMap.put(groupKeys, id, Array.append(old, add));
  };

  // The creator's browser makes a random group key and encrypts it for
  // every member (including itself).
  public shared ({ caller }) func createGroup(name : Text, list : [Principal], wrapped : [WrappedKey]) : async Result.Result<Nat, Text> {
    switch (requireMember(caller)) { case (#err(e)) return #err(e); case _ {} };
    if (Array.find<Principal>(list, func(p) = p == caller) == null) return #err("you must be in the group");
    switch (checkGroupInput(caller, name, list, wrapped)) { case (?e) return #err(e); case null {} };
    let id = nextGroup;
    nextGroup += 1;
    groups := nMap.put(groups, id, { id; name; members = list; epoch = 0; createdBy = caller; createdAt = Time.now() });
    storeKeys(id, 0, caller, wrapped);
    #ok(id);
  };

  // Any membership change (add, remove, leave) starts a new key epoch, so
  // people who leave can't read what comes after.
  public shared ({ caller }) func updateGroup(id : Nat, name : Text, list : [Principal], wrapped : [WrappedKey]) : async Result.Result<Nat, Text> {
    let me = switch (requireMember(caller)) { case (#ok(m)) m; case (#err(e)) return #err(e) };
    let g = switch (nMap.get(groups, id)) { case (?g) g; case null return #err("group not found") };
    if (not inGroup(g, caller)) return #err("not in this group");
    // removing someone other than yourself: group creator or admin only
    for (p in g.members.vals()) {
      if (p != caller and Array.find<Principal>(list, func(x) = x == p) == null and g.createdBy != caller and not me.isAdmin) {
        return #err("only the group creator or an admin can remove people");
      };
    };
    if (list.size() == 0) {
      groups := nMap.delete(groups, id);
      groupKeys := nMap.delete(groupKeys, id);
      return #ok(0);
    };
    switch (checkGroupInput(caller, name, list, wrapped)) { case (?e) return #err(e); case null {} };
    let epoch = g.epoch + 1;
    groups := nMap.put(groups, id, { g with name; members = list; epoch });
    storeKeys(id, epoch, caller, wrapped);
    #ok(epoch);
  };

  // ---------- WebRTC signaling (encrypted end to end) ----------

  public shared ({ caller }) func signal(to : Principal, iv : Text, data : Text) : async Result.Result<(), Text> {
    switch (requireMember(caller)) { case (#err(e)) return #err(e); case _ {} };
    if (activeMember(to) == null) return #err("recipient not found");
    if (data.size() == 0 or data.size() > MAX_SIGNAL or iv.size() > 64) return #err("invalid signal");
    let id = nextSignal;
    nextSignal += 1;
    signals := nMap.put(signals, id, { id; from = caller; to; iv; data; time = Time.now() });
    #ok;
  };

  // ---------- admin ----------

  public shared ({ caller }) func createInvite(email : Text, isAdmin : Bool) : async Result.Result<Text, Text> {
    let me = switch (requireAdmin(caller)) { case (#ok(m)) m; case (#err(e)) return #err(e) };
    switch (await makeInvite(email, isAdmin, me.email)) {
      case (#ok(i)) #ok(i.token);
      case (#err(e)) #err(e);
    };
  };

  public shared query ({ caller }) func listInvites() : async Result.Result<[Invite], Text> {
    switch (requireAdmin(caller)) {
      case (#err(e)) #err(e);
      case (#ok(_)) #ok(Iter.toArray(tMap.vals(invites)));
    };
  };

  public shared ({ caller }) func cancelInvite(token : Text) : async Result.Result<(), Text> {
    switch (requireAdmin(caller)) { case (#err(e)) return #err(e); case _ {} };
    invites := tMap.delete(invites, token);
    #ok;
  };

  public shared ({ caller }) func setMemberActive(p : Principal, active : Bool) : async Result.Result<(), Text> {
    switch (requireAdmin(caller)) { case (#err(e)) return #err(e); case _ {} };
    let m = switch (pMap.get(members, p)) { case (?m) m; case null return #err("member not found") };
    if (p == caller and not active) return #err("you can't deactivate yourself");
    members := pMap.put(members, p, { m with active });
    #ok;
  };

  public shared ({ caller }) func setMemberAdmin(p : Principal, isAdmin : Bool) : async Result.Result<(), Text> {
    switch (requireAdmin(caller)) { case (#err(e)) return #err(e); case _ {} };
    let m = switch (pMap.get(members, p)) { case (?m) m; case null return #err("member not found") };
    if (not isAdmin and m.isAdmin and adminCount() <= 1) return #err("the workspace needs at least one admin");
    members := pMap.put(members, p, { m with isAdmin });
    #ok;
  };

  public shared ({ caller }) func removeMember(p : Principal) : async Result.Result<(), Text> {
    switch (requireAdmin(caller)) { case (#err(e)) return #err(e); case _ {} };
    if (p == caller) return #err("you can't remove yourself");
    let m = switch (pMap.get(members, p)) { case (?m) m; case null return #err("member not found") };
    members := pMap.delete(members, p);
    byEmail := tMap.delete(byEmail, m.email);
    #ok;
  };

  public shared ({ caller }) func setSettings(name : Text, days : Nat) : async Result.Result<(), Text> {
    switch (requireAdmin(caller)) { case (#err(e)) return #err(e); case _ {} };
    if (name.size() == 0 or name.size() > MAX_NAME) return #err("name must be 1-60 characters");
    if (days < 1 or days > 3650) return #err("retention must be 1-3650 days");
    workspace := name;
    retentionDays := days;
    cleanup();
    #ok;
  };
};
