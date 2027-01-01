/** Read the corpus release version from a public Git tag. */
export function corpusRelease(tag: string): string | undefined {
  return /^(?:baselabs_request_seal-)?(v[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?)$/.exec(tag)?.[1];
}
