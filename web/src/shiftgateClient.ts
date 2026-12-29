import initWasm, {
  WasmShiftGateSession,
  verify_detached_vault_record_wasm,
} from './wasm/shiftgate_wasm';

export interface SignedVaultRecord {
  id: string;
  title: string;
  classification: string;
  content: string;
  content_sha256: string;
  updated_at_unix: number;
  operator_kid: string;
  signature_suite: string;
  signature_b64: string;
}

export interface VaultHttpResponse {
  ok: boolean;
  status: string;
  operator_kid?: string;
  records?: SignedVaultRecord[];
  trust_bundle_json?: string;
  error?: string;
}

interface ChallengeHttpResponse {
  challenge_ticket_hex: string;
  server_unix: number;
  expires_in: number;
}

export interface NewRecordInput {
  id: string;
  title: string;
  classification: string;
  content: string;
}

let wasmReadyPromise: Promise<void> | null = null;

export async function ensureShiftGateWasm(): Promise<void> {
  if (!wasmReadyPromise) {
    wasmReadyPromise = initWasm().then(() => undefined);
  }
  return wasmReadyPromise;
}

export async function verifyRecordDetachedInWasm(
  trustBundleJson: string,
  record: SignedVaultRecord,
): Promise<{ suite: string; kid: string; elapsedMs: number }> {
  await ensureShiftGateWasm();
  const t0 = performance.now();
  const tag = verify_detached_vault_record_wasm(trustBundleJson, JSON.stringify(record));
  const elapsedMs = Math.max(0.1, Math.round((performance.now() - t0) * 10) / 10);
  const [suite, kid] = tag.split(':');
  return { suite: suite ?? record.signature_suite, kid: kid ?? record.operator_kid, elapsedMs };
}

/**
 * Reusable TypeScript SDK wrapping `WasmShiftGateSession`.
 * - Zero secrets, seeds, or private signing keys ever cross into JavaScript heap strings.
 * - Failed passphrase unsealing aborts inside WASM with 0 network requests.
 * - Every HTTP response is mutually authenticated & decrypted with an ephemeral 32-byte
 *   `AES-256-GCM` key encapsulated inside the `X25519 + ML-KEM-1024` request envelope.
 */
export class ShiftGateClient {
  private session: WasmShiftGateSession | null;
  private readonly baseUrl: string;

  private constructor(session: WasmShiftGateSession, baseUrl: string) {
    this.session = session;
    this.baseUrl = baseUrl.replace(/\/+$/, '');
  }

  static async unlock(
    keyfileText: string,
    passphrase: string,
    baseUrl = '',
  ): Promise<ShiftGateClient> {
    await ensureShiftGateWasm();
    const session = WasmShiftGateSession.unlock(keyfileText, passphrase);
    return new ShiftGateClient(session, baseUrl);
  }

  get isUnlocked(): boolean {
    return this.session !== null && this.session.is_unlocked;
  }

  get operatorLabel(): string {
    return this.session?.operator_label ?? '';
  }

  get operatorKid(): string {
    return this.session?.operator_kid ?? '';
  }

  get serverKemKid(): string {
    return this.session?.server_kem_kid ?? '';
  }

  get gatewayPrefix(): string {
    return this.session?.gateway_prefix ?? '';
  }

  lockAndZeroize(): void {
    if (this.session) {
      try {
        this.session.zeroize();
        this.session.free();
      } catch {
        // Ignore double-free if already released
      } finally {
        this.session = null;
      }
    }
  }

  private requireSession(): WasmShiftGateSession {
    if (!this.session || !this.session.is_unlocked) {
      throw new Error('WASM session is locked and zeroized');
    }
    return this.session;
  }

  private async fetchStatelessChallenge(prefix: string): Promise<ChallengeHttpResponse> {
    const res = await fetch(`${this.baseUrl}${prefix}challenge`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store',
      },
      body: '{}',
    });
    if (!res.ok) {
      throw new Error(`Gateway challenge endpoint rejected request (HTTP ${res.status})`);
    }
    return (await res.json()) as ChallengeHttpResponse;
  }

  private async executeSealedAction(
    action: 'ping' | 'list' | 'upsert' | 'delete',
    commandPayload: Record<string, unknown>,
  ): Promise<VaultHttpResponse> {
    const session = this.requireSession();
    const prefix = session.gateway_prefix;
    const challenge = await this.fetchStatelessChallenge(prefix);

    const prepared = session.prepare_request(
      action,
      challenge.challenge_ticket_hex,
      challenge.server_unix,
      JSON.stringify(commandPayload),
    );

    let requestId = 0;
    let token = '';
    let envelope: Uint8Array;
    try {
      requestId = prepared.request_id;
      token = prepared.token;
      envelope = prepared.envelope;
    } finally {
      prepared.free();
    }

    try {
      const res = await fetch(`${this.baseUrl}${prefix}${action}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/octet-stream',
          'X-CrypShift-Token': token,
          'Cache-Control': 'no-store',
        },
        body: envelope as unknown as BodyInit,
      });

      const wireBuf = new Uint8Array(await res.arrayBuffer());
      const contentType = res.headers.get('content-type') ?? '';

      // Pre-decapsulation rejections (e.g. revoked key or malformed token) cannot know `resp_key`
      // and return HTTP >= 400. Importantly, any HTTP 2xx response MUST pass `open_response` below
      // and verify under AES-256-GCM(resp_key), so rewriting 401 -> 200 `{"ok":true}` in Burp fails!
      if (res.status >= 400 && contentType.includes('application/json')) {
        session.discard_request(requestId);
        let detail = `Gateway rejected request (HTTP ${res.status}, unsealed pre-KEM rejection)`;
        try {
          const parsed = JSON.parse(new TextDecoder().decode(wireBuf)) as { error?: string };
          if (parsed.error) {
            detail = `${detail}: ${parsed.error}`;
          }
        } catch {
          // Keep generic detail
        }
        throw new Error(detail);
      }

      const verifiedJson = session.open_response(requestId, res.status, wireBuf);
      const parsed = JSON.parse(verifiedJson) as VaultHttpResponse;
      if (!parsed.ok || res.status >= 400) {
        throw new Error(parsed.error ?? `Authenticated error response (HTTP ${res.status})`);
      }
      return parsed;
    } finally {
      session.discard_request(requestId);
    }
  }

  async ping(): Promise<VaultHttpResponse> {
    return this.executeSealedAction('ping', { op: 'ping' });
  }

  async listRecords(): Promise<{
    records: SignedVaultRecord[];
    trustBundleJson: string;
  }> {
    const resp = await this.executeSealedAction('list', { op: 'list' });
    return {
      records: resp.records ?? [],
      trustBundleJson: resp.trust_bundle_json ?? '',
    };
  }

  async upsertRecord(input: NewRecordInput): Promise<VaultHttpResponse> {
    const session = this.requireSession();
    const nowUnix = Math.floor(Date.now() / 1000);
    const signedRecordJson = session.sign_vault_record(
      input.id.trim().toLowerCase(),
      input.title,
      input.classification,
      input.content,
      nowUnix,
    );
    const record = JSON.parse(signedRecordJson) as SignedVaultRecord;
    return this.executeSealedAction('upsert', { op: 'upsert', record });
  }

  async deleteRecord(id: string): Promise<VaultHttpResponse> {
    return this.executeSealedAction('delete', { op: 'delete', id });
  }
}

