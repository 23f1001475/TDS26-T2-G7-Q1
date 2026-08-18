// Stateless evaluator for the release gate payload
function evaluateReleaseGate(req) {
  const violations = new Set();

  const wf = req.workflow || {};
  const perms = wf.permissions || {};
  const requiredPerms = { contents: 'read', packages: 'write', 'id-token': 'none' };
  const permKeys = Object.keys(perms).sort();
  const requiredKeys = Object.keys(requiredPerms).sort();
  // Exact keys and exact values
  if (permKeys.length !== requiredKeys.length || !requiredKeys.every(k => perms.hasOwnProperty(k))) {
    violations.add('EXCESS_PERMISSION');
  } else {
    for (const k of requiredKeys) {
      if (perms[k] !== requiredPerms[k]) {
        violations.add('EXCESS_PERMISSION');
        break;
      }
    }
  }

  // Pull request trigger safety
  if (req.event === 'pull_request') {
    if (wf.trigger !== 'pull_request') violations.add('UNSAFE_PR_TRIGGER');
  }

  // Tests, matrix and failFast
  if (!wf.testsPassed || !wf.matrixComplete || wf.failFast !== false) {
    violations.add('TESTS_INCOMPLETE');
  }

  // Actions pinning
  const actions = wf.actions || [];
  for (const a of actions) {
    if (!a || !a.owner) continue;
    if (a.owner === 'actions') {
      // allowed to use version tags like v4
    } else {
      // must be a 40-character lowercase hex SHA
      if (!a.ref || !/^[0-9a-f]{40}$/.test(a.ref)) violations.add('MUTABLE_ACTION');
    }
  }

  // Image constraints
  const img = req.image || {};
  if (!img.multiStage) violations.add('SINGLE_STAGE_IMAGE');
  if (img.runsAsRoot) violations.add('ROOT_RUNTIME');
  if (!(img.secretMode === 'none' || img.secretMode === 'buildkit')) violations.add('SECRET_IN_LAYER');
  if (typeof img.criticalVulnerabilities === 'number') {
    if (img.criticalVulnerabilities !== 0) violations.add('CRITICAL_CVE');
  } else {
    // missing field treat as violation
    violations.add('CRITICAL_CVE');
  }
  if (!img.digestPinned) violations.add('UNPINNED_IMAGE');

  // Production additional checks
  if (req.target === 'production') {
    if (!(req.event === 'push' && req.ref === 'refs/heads/main')) violations.add('INVALID_PRODUCTION_REF');
    if (!wf.environmentApproval) violations.add('APPROVAL_REQUIRED');
  }

  const out = Array.from(violations);
  return { decision: out.length === 0 ? 'promote' : 'block', violations: out };
}

module.exports = { evaluateReleaseGate };
