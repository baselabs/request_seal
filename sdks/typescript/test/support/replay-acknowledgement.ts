import assert from 'node:assert/strict';
import {createConnection, createServer, type Socket} from 'node:net';

/** Forward a real PostgreSQL exchange and drop one committed write's result. */
export async function loseAcknowledgement(url: string, command: RegExp) {
  const destination = new URL(url);
  assert.ok(!destination.searchParams.has('sslmode'), 'The PostgreSQL test service uses plaintext on loopback');
  const sockets = new Set<Socket>();
  let lost = 0;
  const server = createServer(client => {
    const backend = createConnection({host: destination.hostname, port: Number(destination.port || 5432)});
    sockets.add(client);
    sockets.add(backend);
    let buffered = Buffer.alloc(0);
    let withholding = false;
    client.on('error', () => backend.destroy());
    backend.on('error', () => client.destroy());
    client.on('close', () => {sockets.delete(client); backend.destroy();});
    backend.on('close', () => {sockets.delete(backend); client.destroy();});
    client.pipe(backend);
    backend.on('data', (chunk: Buffer) => {
      buffered = Buffer.concat([buffered, chunk]);
      while (buffered.length >= 5) {
        const size = buffered.readUInt32BE(1) + 1;
        if (buffered.length < size) break;
        const frame = buffered.subarray(0, size);
        buffered = buffered.subarray(size);
        const tag = frame[0];
        if (tag === 67 && command.test(frame.toString('ascii', 5, frame.length - 1))) withholding = true;
        if (!withholding) client.write(frame);
        // ReadyForQuery with an idle transaction state follows the autocommit.
        if (withholding && tag === 90 && frame[5] === 73) {
          lost++;
          client.destroy();
          break;
        }
      }
    });
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  const route = new URL(url);
  route.hostname = '127.0.0.1';
  route.port = String(address.port);
  return {
    url: route.toString(),
    lost: () => lost,
    async close() {
      for (const socket of sockets) socket.destroy();
      await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    },
  };
}
