// Browser-to-browser files, voice and video over WebRTC.
//
// Media and file bytes travel directly between the two browsers, encrypted
// by WebRTC (DTLS/SRTP). They never pass through the canister. The
// handshake (offer/answer) does pass through the canister, but encrypted
// with the pairwise key, so the canister can't read or alter it — which
// also means it can't slip itself into the middle of the connection.
//
// If both people sit behind strict firewalls, a direct connection may be
// impossible; set VITE_ICE_SERVERS with a TURN server for that case. A TURN
// server only relays the already-encrypted stream.

export type FileMeta = { name: string; size: number; mime: string };
export type Media = 'audio' | 'video';

export type SignalBody =
  | { k: 'offer'; sid: string; purpose: 'file'; sdp: string; meta: FileMeta }
  | { k: 'offer'; sid: string; purpose: 'call'; sdp: string; media: Media }
  | { k: 'answer'; sid: string; sdp: string }
  | { k: 'reject'; sid: string; reason?: string }
  | { k: 'hangup'; sid: string };

export type CallPhase = 'calling' | 'ringing' | 'connecting' | 'active';
export type CallState = {
  sid: string;
  peer: string;
  media: Media;
  phase: CallPhase;
  local?: MediaStream;
  remote?: MediaStream;
  muted: boolean;
  camOff: boolean;
  startedAt?: number;
};

export type Hooks = {
  sendSignal(to: string, body: SignalBody): Promise<void>;
  onIncomingFile(from: string, sid: string, meta: FileMeta): void;
  onFileProgress(sid: string, done: number, total: number): void;
  onFileReceived(from: string, sid: string, meta: FileMeta, blob: Blob): void;
  onFileFinished(sid: string, ok: boolean, note?: string): void; // both sides
  onCall(state: CallState | null, note?: string): void;
};

type Session = {
  sid: string;
  peer: string;
  purpose: 'file' | 'call';
  pc?: RTCPeerConnection;
  offerSdp?: string;
  meta?: FileMeta;
  file?: File;
  timer?: ReturnType<typeof setTimeout>;
};

const CHUNK = 16 * 1024;
const RING_MS = 45_000;
const FILE_WAIT_MS = 120_000;
export const MAX_FILE = 2 * 1024 * 1024 * 1024; // 2 GB

function iceServers(): RTCIceServer[] {
  const raw = import.meta.env.VITE_ICE_SERVERS as string | undefined;
  if (raw) {
    try {
      return JSON.parse(raw) as RTCIceServer[];
    } catch {
      console.warn('VITE_ICE_SERVERS is not valid JSON, using the default STUN server');
    }
  }
  return [{ urls: 'stun:stun.cloudflare.com:3478' }];
}

// Send the whole SDP in one signal instead of trickling candidates:
// each signal is a canister call, so fewer is faster and cheaper.
function gathered(pc: RTCPeerConnection): Promise<void> {
  if (pc.iceGatheringState === 'complete') return Promise.resolve();
  return new Promise((resolve) => {
    const t = setTimeout(resolve, 3000);
    pc.addEventListener('icegatheringstatechange', () => {
      if (pc.iceGatheringState === 'complete') {
        clearTimeout(t);
        resolve();
      }
    });
  });
}

const newSid = () => Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, '0')).join('');

export class RtcHub {
  private sessions = new Map<string, Session>();
  private call: CallState | null = null;
  private hooks: Hooks;

  constructor(hooks: Hooks) {
    this.hooks = hooks;
  }

  private newPc(s: Session): RTCPeerConnection {
    const pc = new RTCPeerConnection({ iceServers: iceServers() });
    s.pc = pc;
    pc.addEventListener('connectionstatechange', () => {
      if (pc.connectionState === 'failed') {
        if (s.purpose === 'call') this.endCall('Could not connect. A firewall may be blocking direct connections.');
        else this.finishFile(s, false, 'Could not connect directly to the other person.');
      }
      if (pc.connectionState === 'connected' && s.purpose === 'call' && this.call?.sid === s.sid) {
        this.setCall({ ...this.call, phase: 'active', startedAt: Date.now() });
      }
    });
    return pc;
  }

  private close(s: Session) {
    clearTimeout(s.timer);
    try {
      s.pc?.close();
    } catch {
      /* already closed */
    }
    this.sessions.delete(s.sid);
  }

  private async offer(s: Session, body: (sdp: string) => SignalBody) {
    const pc = s.pc!;
    await pc.setLocalDescription(await pc.createOffer());
    await gathered(pc);
    await this.hooks.sendSignal(s.peer, body(pc.localDescription!.sdp));
  }

  private async answer(s: Session) {
    const pc = s.pc!;
    await pc.setRemoteDescription({ type: 'offer', sdp: s.offerSdp! });
    await pc.setLocalDescription(await pc.createAnswer());
    await gathered(pc);
    await this.hooks.sendSignal(s.peer, { k: 'answer', sid: s.sid, sdp: pc.localDescription!.sdp });
  }

  // ---------- incoming signals ----------

  async handle(from: string, body: SignalBody, ageMs: number) {
    if (body.k === 'offer') {
      if (ageMs > 60_000 || this.sessions.has(body.sid)) return; // stale or duplicate
      if (body.purpose === 'file') {
        this.sessions.set(body.sid, { sid: body.sid, peer: from, purpose: 'file', offerSdp: body.sdp, meta: body.meta });
        this.hooks.onIncomingFile(from, body.sid, body.meta);
      } else {
        if (this.call) {
          await this.hooks.sendSignal(from, { k: 'reject', sid: body.sid, reason: 'busy' });
          return;
        }
        const s: Session = { sid: body.sid, peer: from, purpose: 'call', offerSdp: body.sdp };
        s.timer = setTimeout(() => this.call?.sid === s.sid && this.call.phase === 'ringing' && this.endCall('Missed call'), RING_MS);
        this.sessions.set(body.sid, s);
        this.setCall({ sid: body.sid, peer: from, media: body.media, phase: 'ringing', muted: false, camOff: false });
      }
      return;
    }
    const s = this.sessions.get(body.sid);
    if (!s || s.peer !== from) return;
    if (body.k === 'answer') {
      await s.pc?.setRemoteDescription({ type: 'answer', sdp: body.sdp });
      if (s.purpose === 'call' && this.call?.sid === s.sid) this.setCall({ ...this.call, phase: 'connecting' });
    } else if (body.k === 'reject') {
      if (s.purpose === 'call') this.endCall(body.reason === 'busy' ? 'They are on another call.' : 'Call declined.');
      else this.finishFile(s, false, 'They declined the file.');
    } else if (body.k === 'hangup') {
      if (s.purpose === 'call') this.endCall('Call ended.');
      else this.finishFile(s, false, 'Transfer cancelled.');
    }
  }

  // ---------- files ----------

  async sendFile(to: string, file: File): Promise<string> {
    if (file.size > MAX_FILE) throw new Error('Files up to 2 GB');
    const meta: FileMeta = { name: file.name, size: file.size, mime: file.type || 'application/octet-stream' };
    const s: Session = { sid: newSid(), peer: to, purpose: 'file', meta, file };
    this.sessions.set(s.sid, s);
    const pc = this.newPc(s);
    const dc = pc.createDataChannel('file', { ordered: true });
    dc.binaryType = 'arraybuffer';
    dc.onopen = () => this.pump(s, dc);
    dc.onmessage = (e) => e.data === 'ok' && this.finishFile(s, true);
    s.timer = setTimeout(() => this.finishFile(s, false, 'No answer. They need to be online to receive files.'), FILE_WAIT_MS);
    await this.offer(s, (sdp) => ({ k: 'offer', sid: s.sid, purpose: 'file', sdp, meta }));
    return s.sid;
  }

  private async pump(s: Session, dc: RTCDataChannel) {
    clearTimeout(s.timer);
    const file = s.file!;
    dc.bufferedAmountLowThreshold = 1 << 20;
    let off = 0;
    try {
      while (off < file.size) {
        if (dc.bufferedAmount > 4 << 20) {
          await new Promise<void>((r) => dc.addEventListener('bufferedamountlow', () => r(), { once: true }));
        }
        if (dc.readyState !== 'open') throw new Error('closed');
        const buf = await file.slice(off, off + CHUNK).arrayBuffer();
        dc.send(buf);
        off += buf.byteLength;
        this.hooks.onFileProgress(s.sid, off, file.size);
      }
      dc.send('eof');
    } catch {
      this.finishFile(s, false, 'Connection lost during transfer.');
    }
  }

  async acceptFile(sid: string) {
    const s = this.sessions.get(sid);
    if (!s || s.purpose !== 'file') return;
    const meta = s.meta!;
    const pc = this.newPc(s);
    const parts: ArrayBuffer[] = [];
    let got = 0;
    pc.ondatachannel = (e) => {
      const dc = e.channel;
      dc.binaryType = 'arraybuffer';
      dc.onmessage = (m) => {
        if (typeof m.data === 'string') {
          if (m.data !== 'eof') return;
          if (got !== meta.size) {
            this.finishFile(s, false, 'File arrived incomplete.');
            return;
          }
          dc.send('ok');
          this.hooks.onFileReceived(s.peer, sid, meta, new Blob(parts, { type: meta.mime }));
          setTimeout(() => this.finishFile(s, true), 500);
          return;
        }
        parts.push(m.data as ArrayBuffer);
        got += (m.data as ArrayBuffer).byteLength;
        if (got > meta.size) this.finishFile(s, false, 'Received more data than announced.');
        else this.hooks.onFileProgress(sid, got, meta.size);
      };
    };
    await this.answer(s);
  }

  async declineFile(sid: string) {
    const s = this.sessions.get(sid);
    if (!s) return;
    this.close(s);
    await this.hooks.sendSignal(s.peer, { k: 'reject', sid });
  }

  async cancelFile(sid: string) {
    const s = this.sessions.get(sid);
    if (!s) return;
    this.finishFile(s, false, 'Cancelled.');
    await this.hooks.sendSignal(s.peer, { k: 'hangup', sid }).catch(() => {});
  }

  private finishFile(s: Session, ok: boolean, note?: string) {
    if (!this.sessions.has(s.sid)) return;
    this.close(s);
    this.hooks.onFileFinished(s.sid, ok, note);
  }

  // ---------- calls ----------

  private setCall(c: CallState | null, note?: string) {
    this.call = c;
    this.hooks.onCall(c ? { ...c } : null, note);
  }

  private wireMedia(s: Session, local: MediaStream) {
    const pc = this.newPc(s);
    for (const t of local.getTracks()) pc.addTrack(t, local);
    const remote = new MediaStream();
    pc.ontrack = (e) => {
      remote.addTrack(e.track);
      if (this.call?.sid === s.sid) this.setCall({ ...this.call, remote });
    };
  }

  async startCall(to: string, media: Media) {
    if (this.call) throw new Error('You are already in a call');
    const local = await navigator.mediaDevices.getUserMedia({ audio: true, video: media === 'video' });
    const s: Session = { sid: newSid(), peer: to, purpose: 'call' };
    this.sessions.set(s.sid, s);
    this.setCall({ sid: s.sid, peer: to, media, phase: 'calling', local, muted: false, camOff: false });
    this.wireMedia(s, local);
    s.timer = setTimeout(() => this.call?.sid === s.sid && this.call.phase === 'calling' && this.hangup('No answer.'), RING_MS);
    try {
      await this.offer(s, (sdp) => ({ k: 'offer', sid: s.sid, purpose: 'call', sdp, media }));
    } catch (e) {
      this.endCall(String((e as Error).message ?? e));
    }
  }

  async acceptCall() {
    const c = this.call;
    const s = c && this.sessions.get(c.sid);
    if (!c || !s || c.phase !== 'ringing') return;
    clearTimeout(s.timer);
    let local: MediaStream;
    try {
      local = await navigator.mediaDevices.getUserMedia({ audio: true, video: c.media === 'video' });
    } catch {
      await this.declineCall();
      this.setCall(null, 'Microphone/camera permission was denied.');
      return;
    }
    this.setCall({ ...c, phase: 'connecting', local });
    this.wireMedia(s, local);
    await this.answer(s);
  }

  async declineCall() {
    const c = this.call;
    if (!c) return;
    const s = this.sessions.get(c.sid);
    if (s) this.close(s);
    this.setCall(null);
    await this.hooks.sendSignal(c.peer, { k: 'reject', sid: c.sid }).catch(() => {});
  }

  async hangup(note = 'Call ended.') {
    const c = this.call;
    if (!c) return;
    this.endCall(note);
    await this.hooks.sendSignal(c.peer, { k: 'hangup', sid: c.sid }).catch(() => {});
  }

  private endCall(note?: string) {
    const c = this.call;
    if (!c) return;
    c.local?.getTracks().forEach((t) => t.stop());
    const s = this.sessions.get(c.sid);
    if (s) this.close(s);
    this.setCall(null, note);
  }

  toggleMute() {
    const c = this.call;
    if (!c?.local) return;
    const muted = !c.muted;
    c.local.getAudioTracks().forEach((t) => (t.enabled = !muted));
    this.setCall({ ...c, muted });
  }

  toggleCamera() {
    const c = this.call;
    if (!c?.local) return;
    const camOff = !c.camOff;
    c.local.getVideoTracks().forEach((t) => (t.enabled = !camOff));
    this.setCall({ ...c, camOff });
  }
}
