import test from 'node:test';
import assert from 'node:assert/strict';
import { createDatabase } from '../../services/database/db.ts';
import { AuditService } from '../../services/audit/auditService.ts';
import { IdentityService } from '../../services/identity/identityService.ts';
import { SessionManager } from '../../services/session-manager/sessionManager.ts';

test('prevents cross-user session access, ticket replay, and enforces termination cleanup', async () => {
  const db = createDatabase(':memory:');
  const audit = new AuditService(db.raw);
  const identity = new IdentityService(db.raw, audit, 'iso-test-secret');
  const sessionManager = new SessionManager(db.raw, audit, 'iso-test-secret');

  const alice = identity.registerUser({
    username: 'alice_iso',
    password: 'PasswordAlice#1',
    deviceLabel: 'Alice Desktop',
  });
  const bob = identity.registerUser({
    username: 'bob_iso',
    password: 'PasswordBob#1',
    deviceLabel: 'Bob Desktop',
  });

  const aliceSession = await sessionManager.createSession({
    user: alice.user,
    device: alice.device,
    routingMode: 'normal',
    ttlMinutes: 30,
  });

  // Cross-user isolation: Bob must never inspect, ticket, or terminate Alice's session
  assert.equal(sessionManager.getOwnedSession(aliceSession.id, bob.user.id), null);
  assert.equal(sessionManager.terminateSession(aliceSession.id, bob.user.id), null);
  assert.throws(() => {
    sessionManager.createConnectTicket(aliceSession.id, bob.user.id);
  }, /FORBIDDEN/);

  // Single-use ticket can only be consumed once
  const ticketRes = sessionManager.createConnectTicket(aliceSession.id, alice.user.id);
  const firstUse = sessionManager.consumeConnectTicket(ticketRes.ticket);
  assert.equal(firstUse?.id, aliceSession.id);

  const replayUse = sessionManager.consumeConnectTicket(ticketRes.ticket);
  assert.equal(replayUse, null);

  // Termination destroys session and prevents subsequent tickets
  const terminated = sessionManager.terminateSession(aliceSession.id, alice.user.id);
  assert.equal(terminated?.sessionStatus, 'terminated');
  assert.throws(() => {
    sessionManager.createConnectTicket(aliceSession.id, alice.user.id);
  }, /terminated/);

  db.close();
});
