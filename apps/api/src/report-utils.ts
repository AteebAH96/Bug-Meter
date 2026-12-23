export type FingerprintedIssue = { fingerprint: string };

export function compareIssueFingerprints<T extends FingerprintedIssue>(current: T[], previous: T[]): { added: T[]; fixed: T[]; remaining: T[] } {
  const previousKeys = new Set(previous.map((issue) => issue.fingerprint));
  const currentKeys = new Set(current.map((issue) => issue.fingerprint));
  return {
    added: current.filter((issue) => !previousKeys.has(issue.fingerprint)),
    fixed: previous.filter((issue) => !currentKeys.has(issue.fingerprint)),
    remaining: current.filter((issue) => previousKeys.has(issue.fingerprint)),
  };
}

export function redactSharedIssue<T extends { evidence?: string | null; selector?: unknown; boundingBox?: unknown; scanId?: unknown; fingerprint?: unknown }>(issue: T) {
  const { evidence: _evidence, selector: _selector, boundingBox: _boundingBox, scanId: _scanId, fingerprint: _fingerprint, ...safe } = issue;
  return { ...safe, evidence: "Evidence is hidden in shared reports." };
}
