import { makeServer } from './gate.js';

try {
  const server = makeServer(process.env);
  server.listen(Number(process.env.PORT || 8080), '0.0.0.0', () => console.log('Access service ready'));
  process.on('SIGTERM', () => server.close());
} catch {
  console.error('Access service startup failed. Verify private configuration.');
  process.exit(1);
}
