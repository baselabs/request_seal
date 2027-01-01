import {snapshotOptions} from "../../brand.ts";
import {withDeadline, isContext} from "../../context.ts";
import {custodyError} from "../../errors/types.ts";
import {createHolderHandle, type KeyHandle} from "../../key_handle.ts";
import {isPublicKey, bindPublicKey} from "../../public_key.ts";
import {resolveAlgorithm} from "../../crypto/algorithm.ts";
import {ok, err, type Result} from "../../result.ts";
import {validPurpose} from "../../replay/frame.ts";
import {admissionOptions, refusedKey} from "../support.ts";
import {AgentPort, failure} from "./port.ts";
/**
 * Caller-selected local socket and trusted public components; no environment discovery.
 *
 * The agent must sign a fresh confirmation challenge before the handle is returned. Options are
 * `context` or `timeoutMs`, `issuedFor` (the key's purpose), `deny` (a {@link DenySet} that must not
 * list the public key), and `expectedThumbprint` (the RFC 7638 thumbprint that it must have). Both
 * checks run before the agent is contacted.
 */
export async function createSshAgent(
  algorithm: unknown,
  socketPath: unknown,
  publicKey: unknown,
  options: unknown = {},
): Promise<Result<KeyHandle>> {
  try {
    const a = snapshotOptions(options, ["context", "timeoutMs", "issuedFor", "expectedThumbprint", "deny"]);
    if (!a.ok) return err(custodyError("invalid_options"));
    const issuedFor: unknown = Object.hasOwn(a.value, "issuedFor") ? a.value.issuedFor : null;
    const checks = admissionOptions(a.value);
    if (!validPurpose(issuedFor) || !checks)
      return err(custodyError("invalid_options"));
    const spec = resolveAlgorithm(algorithm);
    if (
      !spec.ok ||
      !["EdDSA", "RS256", "ES256", "ES384"].includes(spec.value.jose)
    )
      return err(custodyError("unsupported_algorithm"));
    if (
      typeof socketPath !== "string" ||
      socketPath.length < 1 ||
      !socketPath.startsWith("/") ||
      new TextEncoder().encode(socketPath).length > 103 ||
      socketPath.includes("\0")
    )
      return err(custodyError("invalid_options"));
    if (!isPublicKey(publicKey)) return err(custodyError("invalid_key"));
    if (!bindPublicKey(publicKey, algorithm).ok)
      return err(custodyError("key_mismatch"));
    if (
      Object.hasOwn(a.value, "context") &&
      Object.hasOwn(a.value, "timeoutMs")
    )
      return err(custodyError("invalid_options"));
    const c = Object.hasOwn(a.value, "context")
      ? isContext(a.value.context)
        ? ok(a.value.context)
        : err(custodyError("invalid_options"))
      : withDeadline(
          Object.hasOwn(a.value, "timeoutMs")
            ? { timeoutMs: a.value.timeoutMs }
            : {},
        );
    if (!c.ok) return c;
    const refused = await refusedKey(publicKey, checks);
    if (refused) return err(custodyError(refused));
    const port = new AgentPort(socketPath, publicKey, spec.value, issuedFor);
    const proof = await port.possession(c.value);
    if (!proof.ok) {
      await port.release();
      return proof;
    }
    proof.value.fill(0);
    return createHolderHandle(spec.value, port, ["sign", "verify"], issuedFor);
  } catch (e) {
    return failure(e);
  }
}
/** Caller-selected OpenSSH agent custody construction. */
export const SSHAgent = Object.freeze({
  /** Bind an algorithm and public key to a caller-selected OpenSSH agent socket. */
  create: createSshAgent });
