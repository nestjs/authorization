import {
  MissingPolicyError,
  type AuthorizationError,
  type AuthorizationEvents,
  type CanArgsResolver,
  type DenialReason,
} from '@nestjs/authorization';

// Compile-time checks against the built declarations in `dist`, as a consumer
// sees them. Verified by `tsc -p tests/declarations` after `npm run build`.

// What public signatures name, and what `can()` and `authorize()` throw, can be named by an app.
export type Named = [CanArgsResolver<{ update(user: unknown, id: string): boolean }, 'update'>, DenialReason];
export const reasonOf = (error: AuthorizationError): DenialReason => error.reason;
export const isMissingPolicy = (error: unknown): error is MissingPolicyError => error instanceof MissingPolicyError;

// What the package marks as internal is not in its declarations.
export function internals(events: AuthorizationEvents) {
  // @ts-expect-error internal: only the package publishes events
  events.emit;
  events.events$.subscribe();
}
