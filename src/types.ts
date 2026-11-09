/**
 * One Cove API user. The upstream host is fixed, so these three values are
 * the whole credential: the customer (partner) name the API user was created
 * under, the API user's login name, and its API token (sent as the Login
 * "password").
 */
export interface CoveCredentials {
  partner: string;
  username: string;
  apiToken: string;
}

/** Caller-supplied arguments failed validation. Never reaches Cove. */
export class ArgumentError extends Error {}

/** A credential is missing or malformed. Messages never contain the token. */
export class CredentialError extends Error {}

/**
 * Any non-2xx, redirect, oversized, malformed, or unreachable upstream
 * response, or a JSON-RPC error. `code` is the JSON-RPC error code, `data` the
 * Cove error number (e.g. 1701 = visa invalid), `requestId` the JSON-RPC id
 * this server sent (Cove echoes it) or an upstream request-id header.
 */
export class CoveApiError extends Error {
  constructor(
    message: string,
    readonly status?: number,
    readonly requestId?: string,
    readonly code?: number,
    readonly data?: number,
  ) {
    super(message);
  }
}
