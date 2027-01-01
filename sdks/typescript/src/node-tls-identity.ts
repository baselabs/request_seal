import { X509Certificate } from "node:crypto";
import { isIP } from "node:net";
import { checkServerIdentity, type PeerCertificate } from "node:tls";

/**
 * Match IP literals against the certificate's iPAddress names with OpenSSL.
 * Node 22.23.1 applies IDNA before testing for an IP, so an IPv6 literal
 * such as "::1" becomes empty. DNS names keep Node's checkServerIdentity.
 */
export function checkHostIdentity(host: string, cert: PeerCertificate): Error | undefined {
  if (!isIP(host)) return checkServerIdentity(host, cert);
  try {
    if (new X509Certificate(cert.raw).checkIP(host) !== undefined) return undefined;
  } catch {
    // A certificate OpenSSL cannot parse names no address.
  }
  return Object.assign(new Error("certificate does not name the IP address"), {
    code: "ERR_TLS_CERT_ALTNAME_INVALID",
  });
}
