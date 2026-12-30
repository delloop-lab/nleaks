import test from 'node:test';
import assert from 'node:assert/strict';
import { scanFirebaseRules } from '../server/scanner/firebase.js';
import { createRepo } from '../server/scanner/repo.js';
import { runAudit } from '../server/scanner/index.js';
import { buildZip } from './fixtures.js';

function filesOf(map) {
  return createRepo(Object.entries(map).map(([path, text]) => ({ path, text }))).files;
}

const LEAKY_FIRESTORE_RULES = `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function isSignedIn() { return request.auth != null; }
    function isOwner(userId) { return request.auth.uid == userId; }

    match /posts/{postId} {
      allow read, write: if true;
    }

    match /drafts/{draftId} {
      allow read, write: if request.time < timestamp.date(2027, 1, 1);
    }

    match /notes/{noteId} {
      allow read, write: if request.auth != null;
    }

    match /users/{userId} {
      allow read: if request.auth != null && request.auth.token.admin == true;
      allow create: if request.auth != null && request.auth.uid == userId;
      allow update: if request.auth != null && request.auth.uid == userId;
      allow delete: if request.auth != null && request.auth.uid == userId;
    }

    match /users/{userId}/private/{docId} {
      allow read: if request.auth != null && request.auth.token.verified == true;
    }

    match /profiles/{userId} {
      allow read: if isSignedIn() && isOwner(userId);
      allow create: if isSignedIn() && isOwner(userId) && request.resource.data.keys().hasOnly(['bio']);
      allow update: if isSignedIn() && isOwner(userId)
        && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['bio']);
    }

    match /closed/{docId} {
      allow read: if false;
    }
  }
}
`;

const LEAKY_STORAGE_RULES = `rules_version = '2';
service firebase.storage {
  match /b/{bucket}/o {
    match /uploads/{allPaths=**} {
      allow write: if true;
    }

    match /public/{allPaths=**} {
      allow read: if true;
    }

    match /shared/{allPaths=**} {
      allow read: if request.auth != null;
    }

    match /users/{userId}/{allPaths=**} {
      allow read, write: if request.auth != null && request.auth.uid == userId;
    }
  }
}
`;

test('Firestore rules: flags open rules, test-mode dates, sign-in-only checks, missing ownership, and unrestricted writes', () => {
  const result = scanFirebaseRules(filesOf({
    'firestore.rules': LEAKY_FIRESTORE_RULES,
  }));

  assert.equal(result.stats.rulesFilesChecked, 1);
  assert.equal(result.stats.firestoreRulesFiles, 1);
  assert.equal(result.stats.storageRulesFiles, 0);
  assert.equal(result.stats.alwaysOpenRules, 1);
  assert.equal(result.stats.testModeRules, 1);
  assert.equal(result.stats.authOnlyRules, 1);
  assert.equal(result.stats.ownershipGaps, 1);
  assert.equal(result.stats.unrestrictedWrites, 2);

  const byTitle = (pattern) => result.findings.filter((finding) => pattern.test(finding.title));

  const open = byTitle(/let anyone read and change documents under \/posts/);
  assert.equal(open.length, 1);
  assert.equal(open[0].severity, 'critical');
  assert.equal(open[0].category, 'auth');
  assert.equal(open[0].fixLanguage, 'rules');
  assert.equal(open[0].evidence.file, 'firestore.rules');
  assert.equal(open[0].playbook.length, 3);
  assert.match(open[0].fixPrompt, /Fix only this NLeaks finding/);

  const testMode = byTitle(/temporary test-mode date under \/drafts/);
  assert.equal(testMode.length, 1);
  assert.equal(testMode[0].severity, 'critical');
  assert.match(testMode[0].what, /timestamp\.date|test-mode/);

  const authOnly = byTitle(/under \/notes\/\{noteId\} only checks that someone is signed in/);
  assert.equal(authOnly.length, 1);
  assert.equal(authOnly[0].severity, 'high');
  assert.match(authOnly[0].why, /signed in is not the same as owning/);

  const ownership = byTitle(/under \/users\/\{userId\}\/private\/\{docId\} does not check who owns the document/);
  assert.equal(ownership.length, 1);
  assert.equal(ownership[0].severity, 'medium');
  assert.match(ownership[0].what, /userId/);

  const writes = byTitle(/Firestore (create|update) rule under \/users\/\{userId\} lets clients change any field/);
  assert.deepEqual(
    writes.map((finding) => finding.title.match(/Firestore (\w+)/)[1]).sort(),
    ['create', 'update'],
  );
  for (const finding of writes) {
    assert.equal(finding.severity, 'medium');
    assert.equal(finding.confidence, 'medium');
    assert.match(finding.what, /role.*plan.*credits/);
  }

  assert.equal(
    result.findings.some((finding) => /profiles/.test(finding.title)),
    false,
    'helper-based ownership and field allowlists are not flagged',
  );
  assert.equal(
    result.findings.some((finding) => /closed/.test(finding.title)),
    false,
    'explicit deny rules are not flagged',
  );
  assert.equal(
    result.findings.some((finding) => /\/users\/\{userId\}$/.test(finding.title)),
    false,
    'admin claim and delete-only rules are not flagged',
  );
});

test('Storage rules: flags open writes, open reads, and sign-in-only access while allowing per-user folders', () => {
  const result = scanFirebaseRules(filesOf({
    'storage.rules': LEAKY_STORAGE_RULES,
  }));

  assert.equal(result.stats.storageRulesFiles, 1);
  assert.equal(result.stats.alwaysOpenRules, 2);
  assert.equal(result.stats.authOnlyRules, 1);
  assert.equal(result.findings.length, 3);

  const writeOpen = result.findings.find((finding) => /upload, overwrite, or delete files under \/uploads/.test(finding.title));
  assert.ok(writeOpen);
  assert.equal(writeOpen.severity, 'critical');

  const readOpen = result.findings.find((finding) => /list and download files under \/public/.test(finding.title));
  assert.ok(readOpen);
  assert.equal(readOpen.severity, 'high');

  const authOnly = result.findings.find((finding) => /Storage rule under \/shared\/\{allPaths=\*\*\} only checks that someone is signed in/.test(finding.title));
  assert.ok(authOnly);
  assert.equal(authOnly.severity, 'high');

  assert.equal(result.findings.some((finding) => /users\/\{userId\}/.test(finding.title)), false);
});

test('firebase.json: resolves referenced rules paths and reports missing rules files', () => {
  const result = scanFirebaseRules(filesOf({
    'app/firebase.json': JSON.stringify({
      firestore: { rules: './config/firestore.rules' },
      storage: [{ bucket: 'uploads', rules: './config/storage.rules' }],
    }, null, 2),
    'app/config/firestore.rules': `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /notes/{id} {
      allow read: if request.auth != null && request.auth.uid == id;
    }
  }
}
`,
  }));

  assert.equal(result.stats.firebaseConfigFiles, 1);
  assert.equal(result.stats.rulesFilesChecked, 1);
  assert.equal(result.stats.missingRulesFiles, 1);
  assert.equal(result.findings.length, 1);

  const missing = result.findings[0];
  assert.equal(missing.id.startsWith('auth-firebase-missing-rules-'), true);
  assert.match(missing.title, /firebase\.json configures Storage rules at `\.\/config\/storage\.rules`, but the file is missing/);
  assert.match(missing.what, /app\/config\/storage\.rules/);
  assert.equal(missing.evidence.file, 'app/firebase.json');
  assert.equal(missing.severity, 'medium');
});

test('helper functions are expanded and comments are ignored when judging rules', () => {
  const result = scanFirebaseRules(filesOf({
    'firestore.rules': `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function signedIn() { return request.auth != null; }
    function isOwner(uid) { return request.auth.uid == uid; }

    // allow read, write: if true;
    /* match /ignored/{id} { allow write: if true; } */
    match /comments/{id} {
      allow read: if signedIn();
    }

    match /profiles/{userId} {
      allow read: if signedIn() && isOwner(userId);
      allow write: if signedIn() && isOwner(userId) && request.resource.data.keys().hasOnly(['bio']);
    }
  }
}
`,
  }));

  assert.equal(result.stats.alwaysOpenRules, 0);
  assert.equal(result.stats.authOnlyRules, 1);
  assert.equal(result.stats.ownershipGaps, 0);
  assert.equal(result.stats.unrestrictedWrites, 0);
  assert.equal(result.findings.length, 1);
  assert.match(result.findings[0].title, /under \/comments\/\{id\} only checks that someone is signed in/);
  assert.match(result.findings[0].what, /request\.auth != null/);
});

test('Firebase rules findings appear under Access & auth in a full repo report', async () => {
  const zip = buildZip({
    'firebase.json': JSON.stringify({ firestore: { rules: 'firestore.rules' } }, null, 2),
    'firestore.rules': `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /orders/{orderId} {
      allow read, write: if true;
    }
  }
}
`,
    'src/app.js': 'export const app = true;\n',
  });

  const report = await runAudit({
    id: 'firebase-test',
    target: 'firebase-app.zip',
    kind: 'repo',
    zipBuffer: zip,
    createdAt: new Date().toISOString(),
  });
  const auth = report.categories.find((category) => category.id === 'auth');
  assert.ok(auth);
  assert.equal(auth.status, 'fail');
  assert.ok(auth.findings.some((finding) => /Firestore rules let anyone read and change documents under \/orders/.test(finding.title)));
  assert.ok(auth.checks.some((check) => /Firebase rules file/.test(check)));
  assert.ok(auth.checks.some((check) => /emulator is not run/.test(check)));
  assert.equal(auth.stats.rulesFilesChecked, 1);
  assert.equal(auth.stats.alwaysOpenRules, 1);
});
