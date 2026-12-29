#!/usr/bin/env node
/**
 * ShiftGate End-to-End Security & Protocol Verification Suite
 * Tests real `shiftgate-keygen`, real `shiftgate-daemon` (over Unix Domain Socket + CREDENTIALS_DIRECTORY),
 * and the OPSEC-stripped `wasm-pkg/shiftgate_wasm_bg.wasm` module.
 */

import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const KEYGEN_BIN = path.join(REPO_ROOT, 'target', 'release', 'shiftgate-keygen');
const DAEMON_BIN = path.join(REPO_ROOT, 'target', 'release', 'shiftgate-daemon');
const WASM_JS = path.join(REPO_ROOT, 'wasm-pkg', 'shiftgate_wasm.js');
const WASM_BG = path.join(REPO_ROOT, 'wasm-pkg', 'shiftgate_wasm_bg.wasm');

function unixRequest(socketPath, reqPath, headers, bodyBuf) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        socketPath,
        path: reqPath,
        method: 'POST',
        headers: {
          ...headers,
          'Content-Length': bodyBuf.length,
        },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks),
          });
        });
      },
    );
    req.on('error', reject);
    req.write(bodyBuf);
    req.end();
  });
}

async function waitForSocket(socketPath, timeoutMs = 5000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (fs.existsSync(socketPath)) return;
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`Timed out waiting for daemon socket at ${socketPath}`);
}

async function main() {
  const wasmMod = await import(WASM_JS);
  wasmMod.initSync({ module: fs.readFileSync(WASM_BG) });
  const { WasmShiftGateSession, verify_detached_vault_record_wasm } = wasmMod;

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'shiftgate-e2e-'));
  const serverDir = path.join(tmpRoot, 'server');
  const credsDir = path.join(tmpRoot, 'credentials');
  const opsDir = path.join(tmpRoot, 'operators');
  const recordsDir = path.join(tmpRoot, 'records');
  const socketPath = path.join(tmpRoot, 'api.sock');

  let daemonProc = null;
  try {
    console.log('[1/7] Initializing NIST Category 5 Hybrid vault (alice + bob)...');
    execFileSync(
      KEYGEN_BIN,
      [
        'init',
        '--server-dir',
        serverDir,
        '--credentials-dir',
        credsDir,
        '--operators-dir',
        opsDir,
        '--operator',
        'alice',
        '--socket-path',
        socketPath,
      ],
      { env: { ...process.env, SHIFTGATE_PASSPHRASE: 'alice-strong-passphrase-2026' } },
    );

    execFileSync(
      KEYGEN_BIN,
      [
        'add-operator',
        '--server-dir',
        serverDir,
        '--credentials-dir',
        credsDir,
        '--operators-dir',
        opsDir,
        '--operator',
        'bob',
      ],
      { env: { ...process.env, SHIFTGATE_PASSPHRASE: 'bob-strong-passphrase-2026' } },
    );

    const aliceSgk = fs.readFileSync(
      path.join(opsDir, 'alice', 'shiftgate-alice.sgk'),
      'utf8',
    );
    const bobSgk = fs.readFileSync(path.join(opsDir, 'bob', 'shiftgate-bob.sgk'), 'utf8');

    console.log('[2/7] Verifying wrong passphrase aborts locally in WASM (0 network packets)...');
    assert.throws(() => {
      WasmShiftGateSession.unlock(aliceSgk, 'wrong-passphrase');
    }, /authentication failed/);

    console.log('[3/7] Starting shiftgate-daemon over Unix socket with CREDENTIALS_DIRECTORY...');
    daemonProc = spawn(DAEMON_BIN, [], {
      env: {
        ...process.env,
        CREDENTIALS_DIRECTORY: credsDir,
        SG_SOCKET_PATH: socketPath,
        SG_SERVER_DIR: serverDir,
        SG_RECORDS_DIR: recordsDir,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    await waitForSocket(socketPath);

    const alice = WasmShiftGateSession.unlock(aliceSgk, 'alice-strong-passphrase-2026');
    assert.equal(alice.operator_label, 'alice');
    assert.match(alice.gateway_prefix, /^\/__sgg_[0-9a-f]{48}\/$/);

    // Helper for executing a full PoP cycle against Unix socket (Nginx strips prefix `proxy_pass http://unix:...:...:/`)
    async function runSignedAction(session, action, commandObj) {
      const chlRes = await unixRequest(
        socketPath,
        '/challenge',
        { 'Content-Type': 'application/json' },
        Buffer.from('{}'),
      );
      assert.equal(chlRes.status, 200);
      const chl = JSON.parse(chlRes.body.toString('utf8'));
      assert.equal(chl.challenge_ticket_hex.length, 144); // 72 bytes stateless ticket

      const prep = session.prepare_request(
        action,
        chl.challenge_ticket_hex,
        chl.server_unix,
        JSON.stringify(commandObj),
      );
      const reqId = prep.request_id;
      const token = prep.token;
      const envBytes = Buffer.from(prep.envelope);
      prep.free();

      const actRes = await unixRequest(
        socketPath,
        `/${action}`,
        {
          'Content-Type': 'application/octet-stream',
          'X-CrypShift-Token': token,
        },
        envBytes,
      );
      return { reqId, token, envBytes, actRes };
    }

    console.log('[4/7] Verifying stateless HMAC challenge + hybrid PoP ping + replay rejection...');
    const ping1 = await runSignedAction(alice, 'ping', { op: 'ping' });
    assert.equal(ping1.actRes.status, 200);
    const pingJson = JSON.parse(
      alice.open_response(ping1.reqId, ping1.actRes.status, new Uint8Array(ping1.actRes.body)),
    );
    assert.equal(pingJson.ok, true);
    assert.equal(pingJson.status, 'authenticated');

    // Replay exact same token + envelope -> must be rejected HTTP 401
    const replayRes = await unixRequest(
      socketPath,
      '/ping',
      {
        'Content-Type': 'application/octet-stream',
        'X-CrypShift-Token': ping1.token,
      },
      ping1.envBytes,
    );
    assert.equal(replayRes.status, 401);

    console.log('[5/7] Verifying anti-MITM response authentication (simulated Burp tampering)...');
    const ping2 = await runSignedAction(alice, 'ping', { op: 'ping' });
    assert.equal(ping2.actRes.status, 200);
    const tamperedWire = Buffer.from(ping2.actRes.body);
    tamperedWire[tamperedWire.length - 1] ^= 0xff;
    assert.throws(() => {
      alice.open_response(ping2.reqId, 200, new Uint8Array(tamperedWire));
    }, /mutual response authentication failed/);

    // Also verify forged plaintext JSON response (`{"ok":true}`) fails open_response
    const ping3 = await runSignedAction(alice, 'ping', { op: 'ping' });
    assert.throws(() => {
      alice.open_response(
        ping3.reqId,
        200,
        new Uint8Array(Buffer.from('{"ok":true,"status":"authenticated"}')),
      );
    });

    console.log('[6/7] Verifying detached ML-DSA-87 signed record upsert, list, WASM re-verify & delete...');
    const nowUnix = Math.floor(Date.now() / 1000);
    const signedRecJson = alice.sign_vault_record(
      'key-ceremony-q4',
      'Root Quorum Attestation',
      'RESTRICTED',
      'Quorum 3-of-5 attested under NIST Category 5 Hybrid policy.',
      nowUnix,
    );
    const signedRec = JSON.parse(signedRecJson);

    const up = await runSignedAction(alice, 'upsert', { op: 'upsert', record: signedRec });
    assert.equal(up.actRes.status, 200);
    const upParsed = JSON.parse(
      alice.open_response(up.reqId, up.actRes.status, new Uint8Array(up.actRes.body)),
    );
    assert.equal(upParsed.ok, true);

    // Attempt stale record rollback (updated_at_unix = nowUnix - 10 < nowUnix) -> MUST return 422!
    const staleRec = JSON.parse(
      alice.sign_vault_record(
        'key-ceremony-q4',
        'Rolled Back Title',
        'RESTRICTED',
        'Attempted rollback payload.',
        nowUnix - 10,
      ),
    );
    const rollbackUp = await runSignedAction(alice, 'upsert', {
      op: 'upsert',
      record: staleRec,
    });
    assert.equal(rollbackUp.actRes.status, 422);
    const rollbackParsed = JSON.parse(
      alice.open_response(
        rollbackUp.reqId,
        rollbackUp.actRes.status,
        new Uint8Array(rollbackUp.actRes.body),
      ),
    );
    assert.equal(rollbackParsed.status, 'stale_record_rollback');

    // Drop an unauthenticated forged JSON file directly into recordsDir -> /list MUST ignore it!
    fs.writeFileSync(
      path.join(recordsDir, 'forged-disk.json'),
      JSON.stringify({
        ...signedRec,
        id: 'forged-disk',
        content: 'Unsigned disk injection',
      }),
    );

    const ls = await runSignedAction(alice, 'list', { op: 'list' });
    const lsParsed = JSON.parse(
      alice.open_response(ls.reqId, ls.actRes.status, new Uint8Array(ls.actRes.body)),
    );
    assert.equal(lsParsed.records.length, 1);
    const verifyTag = verify_detached_vault_record_wasm(
      lsParsed.trust_bundle_json,
      JSON.stringify(lsParsed.records[0]),
    );
    assert.equal(verifyTag, `ed25519-mldsa87:${alice.operator_kid}`);

    const del = await runSignedAction(alice, 'delete', {
      op: 'delete',
      id: 'key-ceremony-q4',
    });
    const delParsed = JSON.parse(
      alice.open_response(del.reqId, del.actRes.status, new Uint8Array(del.actRes.body)),
    );
    assert.equal(delParsed.records.length, 0);

    console.log('[7/7] Verifying zero-downtime operator revocation & gateway seed rotation...');
    const bob = WasmShiftGateSession.unlock(bobSgk, 'bob-strong-passphrase-2026');
    const bobKid = bob.operator_kid;
    const bobPing1 = await runSignedAction(bob, 'ping', { op: 'ping' });
    assert.equal(bobPing1.actRes.status, 200);
    bob.open_response(bobPing1.reqId, 200, new Uint8Array(bobPing1.actRes.body));

    // Revoke Bob's KeyId while daemon is running
    execFileSync(KEYGEN_BIN, ['revoke-key', '--server-dir', serverDir, '--key-id', bobKid]);

    // Bob is immediately rejected 401 without restarting daemon
    const bobPing2 = await runSignedAction(bob, 'ping', { op: 'ping' });
    assert.equal(bobPing2.actRes.status, 401);

    // Alice remains unaffected (HTTP 200)
    const alicePingAfter = await runSignedAction(alice, 'ping', { op: 'ping' });
    assert.equal(alicePingAfter.actRes.status, 200);
    alice.open_response(
      alicePingAfter.reqId,
      200,
      new Uint8Array(alicePingAfter.actRes.body),
    );

    // Rotate gateway capability seed
    const oldNginx = fs.readFileSync(path.join(serverDir, 'nginx-shiftgate.conf'), 'utf8');
    execFileSync(KEYGEN_BIN, [
      'rotate-gateway',
      '--server-dir',
      serverDir,
      '--credentials-dir',
      credsDir,
    ]);
    const newNginx = fs.readFileSync(path.join(serverDir, 'nginx-shiftgate.conf'), 'utf8');
    assert.notEqual(oldNginx, newNginx);

    alice.zeroize();
    alice.free();
    bob.zeroize();
    bob.free();

    console.log('\nALL 7 SHIFTGATE E2E SECURITY & PROTOCOL VERIFICATIONS PASSED.');
  } finally {
    if (daemonProc) {
      daemonProc.kill('SIGTERM');
    }
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('E2E Verification Failed:', err);
  process.exit(1);
});

