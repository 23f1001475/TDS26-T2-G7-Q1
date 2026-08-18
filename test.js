const assert = require('assert');
const { evaluateReleaseGate } = require('./release-gate');

function sorted(v) { return v.slice().sort(); }

function assertCase(name, payload, expectedDecision, expectedViolations) {
  const res = evaluateReleaseGate(payload);
  try {
    assert.strictEqual(res.decision, expectedDecision, `${name} decision`);
    assert.deepStrictEqual(sorted(res.violations), sorted(expectedViolations), `${name} violations`);
    console.log(`PASS: ${name}`);
  } catch (e) {
    console.error(`FAIL: ${name}`);
    console.error('  got:', res);
    throw e;
  }
}

// Good baseline (preview)
const goodPreview = {
  target: 'preview',
  event: 'pull_request',
  ref: 'refs/heads/feature/x',
  workflow: {
    trigger: 'pull_request',
    permissions: { contents: 'read', packages: 'write', 'id-token': 'none' },
    testsPassed: true, matrixComplete: true, failFast: false,
    actions: [ { owner: 'actions', name: 'checkout', ref: 'v4' }, { owner: 'acme', name: 'do', ref: '0123456789abcdef0123456789abcdef01234567' } ]
  },
  image: { multiStage: true, runsAsRoot: false, secretMode: 'none', criticalVulnerabilities: 0, digestPinned: true }
};

assertCase('goodPreview', goodPreview, 'promote', []);

// Excess permission
const badPerms = JSON.parse(JSON.stringify(goodPreview));
badPerms.workflow.permissions['issues'] = 'write';
assertCase('excessPerms', badPerms, 'block', ['EXCESS_PERMISSION']);

// Unsafe PR trigger
const badPR = JSON.parse(JSON.stringify(goodPreview));
badPR.workflow.trigger = 'pull_request_target';
assertCase('unsafePR', badPR, 'block', ['UNSAFE_PR_TRIGGER']);

// Tests incomplete
const badTests = JSON.parse(JSON.stringify(goodPreview));
badTests.workflow.testsPassed = false;
assertCase('testsIncomplete', badTests, 'block', ['TESTS_INCOMPLETE']);

// Mutable action (third-party not pinned)
const badAction = JSON.parse(JSON.stringify(goodPreview));
badAction.workflow.actions.push({ owner: 'someone', name: 'action', ref: 'v1' });
assertCase('mutableAction', badAction, 'block', ['MUTABLE_ACTION']);

// Image issues
const badImage = JSON.parse(JSON.stringify(goodPreview));
badImage.image.multiStage = false; badImage.image.runsAsRoot = true; badImage.image.secretMode = 'arg'; badImage.image.criticalVulnerabilities = 2; badImage.image.digestPinned = false;
assertCase('badImage', badImage, 'block', ['SINGLE_STAGE_IMAGE','ROOT_RUNTIME','SECRET_IN_LAYER','CRITICAL_CVE','UNPINNED_IMAGE']);

// Production missing approval and wrong ref
const badProd = JSON.parse(JSON.stringify(goodPreview));
badProd.target = 'production'; badProd.event = 'push'; badProd.ref = 'refs/heads/feature/x';
assertCase('badProd', badProd, 'block', ['INVALID_PRODUCTION_REF','APPROVAL_REQUIRED']);

console.log('All tests passed');
