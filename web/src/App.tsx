import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ShiftGateClient,
  SignedVaultRecord,
  verifyRecordDetachedInWasm,
} from './shiftgateClient';

const IDLE_TIMEOUT_SECONDS = 600;

type ProofTab = 'signature' | 'keyid' | 'canonical';

function formatUnix(ts: number): string {
  if (!ts) return '--';
  return new Date(ts * 1000).toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC');
}

function truncateMiddle(val: string, head = 12, tail = 10): string {
  if (val.length <= head + tail + 3) return val;
  return `${val.slice(0, head)}...${val.slice(-tail)}`;
}

export default function App() {
  const [client, setClient] = useState<ShiftGateClient | null>(null);
  const [keyfileName, setKeyfileName] = useState<string>('');
  const [keyfileText, setKeyfileText] = useState<string>('');
  const [passphrase, setPassphrase] = useState<string>('');
  const [authBusy, setAuthBusy] = useState<boolean>(false);
  const [authError, setAuthError] = useState<string>('');

  const [records, setRecords] = useState<SignedVaultRecord[]>([]);
  const [trustBundleJson, setTrustBundleJson] = useState<string>('');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [proofTab, setProofTab] = useState<ProofTab>('signature');
  const [verifyStatus, setVerifyStatus] = useState<string>('');

  const [actionBusy, setActionBusy] = useState<boolean>(false);
  const [statusBanner, setStatusBanner] = useState<{ kind: 'ok' | 'err'; msg: string } | null>(
    null,
  );

  const [showComposer, setShowComposer] = useState<boolean>(false);
  const [draftId, setDraftId] = useState<string>('');
  const [draftTitle, setDraftTitle] = useState<string>('');
  const [draftClass, setDraftClass] = useState<string>('RESTRICTED');
  const [draftContent, setDraftContent] = useState<string>('');

  const [idleRemaining, setIdleRemaining] = useState<number>(IDLE_TIMEOUT_SECONDS);
  const lastActivityRef = useRef<number>(Date.now());
  const clientRef = useRef<ShiftGateClient | null>(null);
  clientRef.current = client;

  const lockSession = useCallback((reason?: string) => {
    if (clientRef.current) {
      clientRef.current.lockAndZeroize();
    }
    setClient(null);
    setRecords([]);
    setTrustBundleJson('');
    setSelectedId(null);
    setVerifyStatus('');
    setShowComposer(false);
    setPassphrase('');
    setKeyfileText('');
    setKeyfileName('');
    if (reason) {
      setAuthError(reason);
    }
  }, []);

  // 600s idle watchdog + instant pagehide zeroization
  useEffect(() => {
    if (!client) return;
    lastActivityRef.current = Date.now();
    setIdleRemaining(IDLE_TIMEOUT_SECONDS);

    const bump = () => {
      lastActivityRef.current = Date.now();
    };
    const onPageHide = () => {
      if (clientRef.current) {
        clientRef.current.lockAndZeroize();
      }
    };

    window.addEventListener('pointerdown', bump, { passive: true });
    window.addEventListener('keydown', bump, { passive: true });
    window.addEventListener('pagehide', onPageHide);

    const timer = window.setInterval(() => {
      const elapsed = Math.floor((Date.now() - lastActivityRef.current) / 1000);
      const rem = IDLE_TIMEOUT_SECONDS - elapsed;
      if (rem <= 0) {
        lockSession('Session automatically locked and zeroized after 600s of inactivity.');
      } else {
        setIdleRemaining(rem);
      }
    }, 1000);

    return () => {
      window.removeEventListener('pointerdown', bump);
      window.removeEventListener('keydown', bump);
      window.removeEventListener('pagehide', onPageHide);
      window.clearInterval(timer);
    };
  }, [client, lockSession]);

  const refreshVault = useCallback(async (activeClient: ShiftGateClient) => {
    const { records: list, trustBundleJson: tb } = await activeClient.listRecords();
    setRecords(list);
    setTrustBundleJson(tb);
    setSelectedId((prev) => {
      if (prev && list.some((r) => r.id === prev)) return prev;
      return list[0]?.id ?? null;
    });
  }, []);

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    setAuthError('');
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 256 * 1024) {
      setAuthError('Keyfile exceeds 256 KiB safety limit.');
      return;
    }
    const text = await file.text();
    setKeyfileName(file.name);
    setKeyfileText(text);
  };

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError('');
    if (!keyfileText) {
      setAuthError('Select a valid .sgk operator keyfile.');
      return;
    }
    if (!passphrase) {
      setAuthError('Enter the operator keyfile passphrase.');
      return;
    }

    setAuthBusy(true);
    let unlocked: ShiftGateClient | null = null;
    try {
      // Phase 1: Argon2id + AES-256-GCM local unsealing inside WASM linear memory (0 network packets on error)
      unlocked = await ShiftGateClient.unlock(keyfileText, passphrase);
      setPassphrase('');
      setKeyfileText('');

      // Phase 2: Stateless challenge + ML-KEM-1024 + ML-DSA-87 PoP + Bidirectional AES-256-GCM response auth
      await unlocked.ping();
      await refreshVault(unlocked);

      setClient(unlocked);
      setStatusBanner({
        kind: 'ok',
        msg: 'Mutual PQC Proof-of-Possession verified (Ed25519 + ML-DSA-87 / X25519 + ML-KEM-1024).',
      });
    } catch (err) {
      if (unlocked) {
        unlocked.lockAndZeroize();
      }
      const msg = err instanceof Error ? err.message : String(err);
      setAuthError(msg);
    } finally {
      setAuthBusy(false);
    }
  };

  const handlePing = async () => {
    if (!client) return;
    setActionBusy(true);
    setStatusBanner(null);
    try {
      const t0 = performance.now();
      await client.ping();
      const ms = Math.round(performance.now() - t0);
      setStatusBanner({
        kind: 'ok',
        msg: `Bidirectional sealed transport verified in ${ms} ms (stateless HMAC ticket + AES-256-GCM response tag valid).`,
      });
    } catch (err) {
      setStatusBanner({
        kind: 'err',
        msg: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setActionBusy(false);
    }
  };

  const handleCreateRecord = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!client) return;
    setActionBusy(true);
    setStatusBanner(null);
    try {
      await client.upsertRecord({
        id: draftId,
        title: draftTitle,
        classification: draftClass,
        content: draftContent,
      });
      await refreshVault(client);
      setSelectedId(draftId.trim().toLowerCase());
      setShowComposer(false);
      setDraftId('');
      setDraftTitle('');
      setDraftContent('');
      setStatusBanner({
        kind: 'ok',
        msg: 'Record signed in WASM (Ed25519 + ML-DSA-87), sealed via ML-KEM-1024, and persisted with directory fsync.',
      });
    } catch (err) {
      setStatusBanner({
        kind: 'err',
        msg: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setActionBusy(false);
    }
  };

  const handleDeleteRecord = async (id: string) => {
    if (!client) return;
    setActionBusy(true);
    setStatusBanner(null);
    try {
      await client.deleteRecord(id);
      await refreshVault(client);
      setStatusBanner({
        kind: 'ok',
        msg: `Record '${id}' removed via authenticated PoP command.`,
      });
    } catch (err) {
      setStatusBanner({
        kind: 'err',
        msg: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setActionBusy(false);
    }
  };

  const selectedRecord = useMemo(
    () => records.find((r) => r.id === selectedId) ?? null,
    [records, selectedId],
  );

  useEffect(() => {
    setVerifyStatus('');
  }, [selectedId]);

  const handleLocalVerify = async () => {
    if (!selectedRecord || !trustBundleJson) return;
    try {
      const res = await verifyRecordDetachedInWasm(trustBundleJson, selectedRecord);
      setVerifyStatus(
        `Verified in WASM: SHA-256 + ${res.suite} valid for kid ${res.kid} (${res.elapsedMs} ms)`,
      );
    } catch (err) {
      setVerifyStatus(
        `Verification failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  };

  if (!client) {
    return (
      <div className="min-h-screen flex flex-col justify-between bg-[#F5F6F8] px-4 py-10">
        <header className="max-w-5xl w-full mx-auto flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-2.5 h-2.5 rounded-full bg-[#0891B2]" />
            <span className="font-semibold tracking-tight text-sm text-[#0A0B0D]">
              ShiftGate
            </span>
            <span className="text-xs text-[#5B616E] border-l border-[#D8DCE3] pl-2.5">
              PQC Proof-of-Possession Gateway
            </span>
          </div>
          <span className="font-mono text-[11px] text-[#5B616E] bg-white border border-[#E2E8F0] px-2.5 py-1 rounded-md">
            NIST Category 5 Hybrid
          </span>
        </header>

        <main className="max-w-md w-full mx-auto my-12">
          <div className="bg-white border border-[#E2E8F0] rounded-xl p-8 shadow-[0_1px_3px_rgba(10,11,13,0.04)]">
            <p className="font-mono text-[11px] uppercase tracking-wider text-[#0891B2] font-medium mb-2">
              Local WASM Custody Gate
            </p>
            <h1 className="text-xl font-semibold tracking-tight text-[#0A0B0D] mb-2">
              Operator Authentication
            </h1>
            <p className="text-sm text-[#5B616E] leading-relaxed mb-6">
              Your <code className="font-mono text-xs text-[#0A0B0D]">.sgk</code> keyfile is
              unsealed strictly inside local WebAssembly memory via Argon2id. No credentials or
              passphrases are transmitted over the network.
            </p>

            <form onSubmit={handleUnlock} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-[#0A0B0D] mb-1.5">
                  Operator Keyfile (<code className="font-mono">.sgk</code>)
                </label>
                <label className="flex items-center justify-between w-full px-3.5 py-2.5 bg-[#F8FAFC] hover:bg-[#F1F5F9] border border-[#D8DCE3] rounded-lg cursor-pointer transition-colors">
                  <span className="text-xs font-mono text-[#32353D] truncate">
                    {keyfileName || 'Select shiftgate-<operator>.sgk...'}
                  </span>
                  <span className="text-xs font-medium text-[#0891B2] ml-3 shrink-0">
                    Browse
                  </span>
                  <input
                    type="file"
                    accept=".sgk,application/json"
                    onChange={handleFileChange}
                    className="hidden"
                  />
                </label>
              </div>

              <div>
                <label
                  htmlFor="sg-passphrase"
                  className="block text-xs font-medium text-[#0A0B0D] mb-1.5"
                >
                  Keyfile Passphrase
                </label>
                <input
                  id="sg-passphrase"
                  type="password"
                  autoComplete="off"
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  placeholder="Enter Argon2id unsealing passphrase"
                  className="w-full px-3.5 py-2.5 text-sm bg-white border border-[#D8DCE3] rounded-lg focus:outline-none focus:border-[#0891B2] focus:ring-2 focus:ring-[#0891B2]/15"
                />
              </div>

              {authError && (
                <div className="p-3 rounded-lg bg-[#FEF2F2] border border-[#FECACA] text-xs text-[#991B1B] leading-relaxed">
                  {authError}
                </div>
              )}

              <button
                type="submit"
                disabled={authBusy}
                className="w-full py-2.5 px-4 rounded-lg bg-[#0891B2] hover:bg-[#0E7490] disabled:opacity-60 text-white text-sm font-medium transition-colors cursor-pointer"
              >
                {authBusy ? 'Unsealing in WASM (Argon2id)...' : 'Unlock & Verify PoP Session'}
              </button>
            </form>

            <div className="mt-6 pt-5 border-t border-[#EEF0F3] grid grid-cols-3 gap-2 text-[11px] text-[#5B616E]">
              <div>
                <div className="font-medium text-[#0A0B0D]">KDF</div>
                <div className="font-mono">Argon2id</div>
              </div>
              <div>
                <div className="font-medium text-[#0A0B0D]">PoP Signature</div>
                <div className="font-mono">ML-DSA-87</div>
              </div>
              <div>
                <div className="font-medium text-[#0A0B0D]">Transport</div>
                <div className="font-mono">ML-KEM-1024</div>
              </div>
            </div>
          </div>
        </main>

        <footer className="max-w-5xl w-full mx-auto text-center text-xs text-[#5B616E]">
          Powered by CrypShift v0.2.1 | Zero-knowledge capability routing &amp; mutual response
          authentication
        </footer>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-[#F5F6F8] text-[#0A0B0D]">
      <header className="bg-white border-b border-[#E2E8F0]">
        <div className="max-w-6xl mx-auto px-6 py-3.5 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="w-2.5 h-2.5 rounded-full bg-[#059669]" />
            <span className="font-semibold text-sm tracking-tight">ShiftGate Console</span>
            <span className="font-mono text-[11px] bg-[#F5F6F8] border border-[#E2E8F0] px-2 py-0.5 rounded text-[#32353D]">
              Operator: {client.operatorLabel} ({client.operatorKid})
            </span>
            <span className="hidden md:inline-block font-mono text-[11px] text-[#5B616E]">
              KEM: {client.serverKemKid}
            </span>
          </div>

          <div className="flex items-center gap-2.5">
            <span className="font-mono text-[11px] text-[#5B616E] px-2.5 py-1 rounded bg-[#F8FAFC] border border-[#E2E8F0]">
              Auto-zeroize: {Math.floor(idleRemaining / 60)}:
              {String(idleRemaining % 60).padStart(2, '0')}
            </span>
            <button
              type="button"
              onClick={handlePing}
              disabled={actionBusy}
              className="px-3 py-1.5 text-xs font-medium rounded-lg border border-[#D8DCE3] bg-white hover:bg-[#F8FAFC] transition-colors cursor-pointer"
            >
              Verify Transport
            </button>
            <button
              type="button"
              onClick={() => lockSession()}
              className="px-3 py-1.5 text-xs font-medium rounded-lg bg-[#0A0B0D] hover:bg-[#23262F] text-white transition-colors cursor-pointer"
            >
              Lock &amp; Zeroize
            </button>
          </div>
        </div>
      </header>

      <main className="max-w-6xl mx-auto px-6 py-8 space-y-6">
        {statusBanner && (
          <div
            className={`px-4 py-3 rounded-lg border text-xs flex items-center justify-between ${
              statusBanner.kind === 'ok'
                ? 'bg-[#ECFDF5] border-[#A7F3D0] text-[#065F46]'
                : 'bg-[#FEF2F2] border-[#FECACA] text-[#991B1B]'
            }`}
          >
            <span>{statusBanner.msg}</span>
            <button
              type="button"
              onClick={() => setStatusBanner(null)}
              className="ml-4 font-mono text-[11px] underline cursor-pointer"
            >
              Dismiss
            </button>
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-lg font-semibold tracking-tight">
              Signed Governance &amp; Attestation Vault
            </h1>
            <p className="text-xs text-[#5B616E] mt-0.5">
              Every mutation is sealed under hybrid <code className="font-mono">X25519 + ML-KEM-1024</code>{' '}
              and carries a detached <code className="font-mono">Ed25519 + ML-DSA-87</code> operator
              signature verified on disk.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setShowComposer((s) => !s)}
            className="px-4 py-2 rounded-lg bg-[#0891B2] hover:bg-[#0E7490] text-white text-xs font-medium transition-colors cursor-pointer"
          >
            {showComposer ? 'Close Composer' : '+ New Signed Record'}
          </button>
        </div>

        {showComposer && (
          <form
            onSubmit={handleCreateRecord}
            className="bg-white border border-[#E2E8F0] rounded-xl p-6 space-y-4 shadow-[0_1px_2px_rgba(10,11,13,0.03)]"
          >
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div>
                <label className="block text-xs font-medium mb-1">
                  Record ID (<code className="font-mono">[a-z0-9-_]</code>)
                </label>
                <input
                  type="text"
                  required
                  pattern="[a-z0-9\-_]{2,64}"
                  value={draftId}
                  onChange={(e) => setDraftId(e.target.value.toLowerCase())}
                  placeholder="prod-root-rotation-2026"
                  className="w-full px-3 py-2 text-xs font-mono border border-[#D8DCE3] rounded-lg focus:outline-none focus:border-[#0891B2]"
                />
              </div>
              <div>
                <label className="block text-xs font-medium mb-1">Title</label>
                <input
                  type="text"
                  required
                  value={draftTitle}
                  onChange={(e) => setDraftTitle(e.target.value)}
                  placeholder="Q4 Root Key Ceremony Attestation"
                  className="w-full px-3 py-2 text-xs border border-[#D8DCE3] rounded-lg focus:outline-none focus:border-[#0891B2]"
                />
              </div>
              <div>
                <label className="block text-xs font-medium mb-1">Classification</label>
                <select
                  value={draftClass}
                  onChange={(e) => setDraftClass(e.target.value)}
                  className="w-full px-3 py-2 text-xs bg-white border border-[#D8DCE3] rounded-lg focus:outline-none focus:border-[#0891B2]"
                >
                  <option value="RESTRICTED">RESTRICTED</option>
                  <option value="INTERNAL">INTERNAL</option>
                  <option value="PUBLIC-ATTESTED">PUBLIC-ATTESTED</option>
                </select>
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium mb-1">
                Attested Payload / Policy Content
              </label>
              <textarea
                rows={4}
                required
                value={draftContent}
                onChange={(e) => setDraftContent(e.target.value)}
                placeholder="Enter policy directive, key ceremony digest, or configuration state to sign with Ed25519 + ML-DSA-87..."
                className="w-full px-3 py-2 text-xs font-mono border border-[#D8DCE3] rounded-lg focus:outline-none focus:border-[#0891B2]"
              />
            </div>

            <div className="flex justify-end gap-2.5">
              <button
                type="button"
                onClick={() => setShowComposer(false)}
                className="px-3.5 py-2 text-xs font-medium border border-[#D8DCE3] rounded-lg hover:bg-[#F8FAFC] cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={actionBusy}
                className="px-4 py-2 text-xs font-medium bg-[#0891B2] hover:bg-[#0E7490] disabled:opacity-60 text-white rounded-lg cursor-pointer"
              >
                {actionBusy ? 'Signing & Sealing in WASM...' : 'Sign (ML-DSA-87) & Seal to Daemon'}
              </button>
            </div>
          </form>
        )}

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <section className="lg:col-span-5 bg-white border border-[#E2E8F0] rounded-xl overflow-hidden">
            <div className="px-4 py-3 border-b border-[#EEF0F3] flex items-center justify-between">
              <span className="text-xs font-semibold">Verified Records ({records.length})</span>
              <span className="font-mono text-[11px] text-[#5B616E]">fsync + PQC-verified</span>
            </div>
            {records.length === 0 ? (
              <div className="p-8 text-center text-xs text-[#5B616E]">
                No signed records stored yet. Click <strong>+ New Signed Record</strong> to sign
                your first payload in WASM.
              </div>
            ) : (
              <ul className="divide-y divide-[#EEF0F3]">
                {records.map((rec) => {
                  const active = rec.id === selectedId;
                  return (
                    <li
                      key={rec.id}
                      onClick={() => setSelectedId(rec.id)}
                      className={`px-4 py-3.5 cursor-pointer transition-colors ${
                        active ? 'bg-[#ECFEFF]' : 'hover:bg-[#F8FAFC]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-[#0A0B0D] truncate">
                          {rec.title}
                        </span>
                        <span className="font-mono text-[10px] px-2 py-0.5 rounded bg-[#F5F6F8] border border-[#E2E8F0] text-[#32353D] shrink-0">
                          {rec.classification}
                        </span>
                      </div>
                      <div className="mt-1 flex items-center justify-between text-[11px] text-[#5B616E] font-mono">
                        <span>{rec.id}</span>
                        <span>kid:{rec.operator_kid.slice(0, 8)}</span>
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </section>

          <section className="lg:col-span-7 bg-white border border-[#E2E8F0] rounded-xl p-6">
            {!selectedRecord ? (
              <div className="h-full flex items-center justify-center text-xs text-[#5B616E] py-12">
                Select a signed record to inspect its content and detached NIST Category 5 Hybrid
                signature.
              </div>
            ) : (
              <div className="space-y-5">
                <div className="flex flex-wrap items-start justify-between gap-3 pb-4 border-b border-[#EEF0F3]">
                  <div>
                    <div className="flex items-center gap-2">
                      <h2 className="text-base font-semibold">{selectedRecord.title}</h2>
                      <span className="font-mono text-[10px] px-2 py-0.5 rounded bg-[#F5F6F8] border border-[#E2E8F0]">
                        {selectedRecord.classification}
                      </span>
                    </div>
                    <p className="font-mono text-[11px] text-[#5B616E] mt-1">
                      ID: {selectedRecord.id} | Updated: {formatUnix(selectedRecord.updated_at_unix)}
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={actionBusy}
                    onClick={() => handleDeleteRecord(selectedRecord.id)}
                    className="px-3 py-1.5 text-xs font-medium text-[#991B1B] bg-[#FEF2F2] hover:bg-[#FEE2E2] border border-[#FECACA] rounded-lg cursor-pointer"
                  >
                    Delete
                  </button>
                </div>

                <div>
                  <div className="text-xs font-medium text-[#5B616E] mb-1.5">Attested Content</div>
                  <pre className="p-3.5 rounded-lg bg-[#F8FAFC] border border-[#E2E8F0] text-xs font-mono whitespace-pre-wrap break-words text-[#0A0B0D]">
                    {selectedRecord.content}
                  </pre>
                </div>

                <div className="border border-[#E2E8F0] rounded-lg overflow-hidden">
                  <div className="bg-[#F8FAFC] px-3.5 py-2.5 border-b border-[#E2E8F0] flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5">
                      {(['signature', 'keyid', 'canonical'] as ProofTab[]).map((tab) => (
                        <button
                          key={tab}
                          type="button"
                          onClick={() => setProofTab(tab)}
                          className={`px-2.5 py-1 rounded text-[11px] font-medium cursor-pointer ${
                            proofTab === tab
                              ? 'bg-white border border-[#D8DCE3] text-[#0A0B0D]'
                              : 'text-[#5B616E] hover:text-[#0A0B0D]'
                          }`}
                        >
                          {tab === 'signature'
                            ? 'Hybrid Signature'
                            : tab === 'keyid'
                              ? 'Signer Identity'
                              : 'Digest & Suite'}
                        </button>
                      ))}
                    </div>
                    <button
                      type="button"
                      onClick={handleLocalVerify}
                      className="px-2.5 py-1 rounded bg-[#0891B2] hover:bg-[#0E7490] text-white text-[11px] font-medium cursor-pointer"
                    >
                      Re-Verify in Browser WASM
                    </button>
                  </div>

                  <div className="p-3.5 bg-white text-xs font-mono space-y-2">
                    {proofTab === 'signature' && (
                      <div>
                        <div className="text-[11px] text-[#5B616E] mb-1">
                          Detached {selectedRecord.signature_suite} Signature (Base64,{' '}
                          {selectedRecord.signature_b64.length} chars):
                        </div>
                        <div className="p-2.5 bg-[#F8FAFC] border border-[#EEF0F3] rounded break-all max-h-28 overflow-y-auto text-[11px]">
                          {selectedRecord.signature_b64}
                        </div>
                      </div>
                    )}
                    {proofTab === 'keyid' && (
                      <div className="space-y-1.5 text-[11px]">
                        <div>
                          <span className="text-[#5B616E]">Operator KeyId: </span>
                          <span>{selectedRecord.operator_kid}</span>
                        </div>
                        <div>
                          <span className="text-[#5B616E]">Capability Route: </span>
                          <span>{truncateMiddle(client.gatewayPrefix, 14, 8)}</span>
                        </div>
                      </div>
                    )}
                    {proofTab === 'canonical' && (
                      <div className="space-y-1.5 text-[11px]">
                        <div>
                          <span className="text-[#5B616E]">Payload SHA-256: </span>
                          <span className="break-all">{selectedRecord.content_sha256}</span>
                        </div>
                        <div>
                          <span className="text-[#5B616E]">Domain Separator: </span>
                          <span>SG-SIGNED-RECORD-V1 (length-prefixed canonical)</span>
                        </div>
                        <div>
                          <span className="text-[#5B616E]">Suite: </span>
                          <span>{selectedRecord.signature_suite} (NIST Category 5 Hybrid)</span>
                        </div>
                      </div>
                    )}

                    {verifyStatus && (
                      <div className="mt-2 pt-2 border-t border-[#EEF0F3] text-[11px] text-[#065F46]">
                        {verifyStatus}
                      </div>
                    )}
                  </div>
                </div>
              </div>
            )}
          </section>
        </div>
      </main>
    </div>
  );
}

