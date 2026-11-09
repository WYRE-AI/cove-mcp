import { CredentialError, type CoveCredentials } from './types.js';

const MAX_FIELD = 512;
/** Keeps every accepted token comfortably above the 4-character floor of exact-match redaction (redact.ts). */
const MIN_TOKEN = 8;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f]/;

/**
 * Checks the three Cove API user values before any request. The partner name
 * may contain spaces and punctuation (Cove expects the full customer string
 * from the console, e.g. "Acme Corp (admin@acme.example)"), so only control
 * characters and length are restricted there; the token must be visible
 * ASCII. No error message here ever includes the token.
 */
export function validateCredentials(raw: CoveCredentials): CoveCredentials {
  const partner = raw.partner.trim();
  const username = raw.username.trim();
  const apiToken = raw.apiToken.trim();
  if (!partner) throw new CredentialError('No Cove partner (customer name) was provided.');
  if (!username) throw new CredentialError('No Cove API username was provided.');
  if (!apiToken) throw new CredentialError('No Cove API token was provided.');
  if (partner.length > MAX_FIELD || CONTROL.test(partner)) throw new CredentialError('The Cove partner name is too long or contains control characters.');
  if (username.length > MAX_FIELD || CONTROL.test(username)) throw new CredentialError('The Cove API username is too long or contains control characters.');
  if (apiToken.length > MAX_FIELD || !/^[\x21-\x7e]+$/.test(apiToken)) throw new CredentialError('The Cove API token contains invalid characters.');
  if (apiToken.length < MIN_TOKEN) throw new CredentialError(`The Cove API token is too short (at least ${MIN_TOKEN} characters).`);
  return { partner, username, apiToken };
}
