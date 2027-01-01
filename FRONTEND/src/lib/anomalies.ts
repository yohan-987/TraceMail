// Header anomalies come from the backend with a machine `type`. Only some of
// them say something about who the sender claims to be; the rest are
// authentication or message-id problems and belong in their own group.
export interface HeaderAnomalyLike {
  type?: string;
  message: string;
}

const IDENTITY_TYPES = new Set([
  'display_name_authority_impersonation',
  'display_name_brand_impersonation',
  'reply_to_mismatch',
  'return_path_mismatch',
]);

export function isIdentityAnomaly(a: HeaderAnomalyLike): boolean {
  return a.type !== undefined && IDENTITY_TYPES.has(a.type);
}

export function isDisplayNameAnomaly(a: HeaderAnomalyLike): boolean {
  return a.type !== undefined && a.type.startsWith('display_name_');
}

export function splitAnomalies<T extends HeaderAnomalyLike>(anomalies: T[]): { identity: T[]; technical: T[] } {
  return {
    identity: anomalies.filter(isIdentityAnomaly),
    technical: anomalies.filter((a) => !isIdentityAnomaly(a)),
  };
}
