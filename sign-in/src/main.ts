import { readConfig } from "./config.ts";
import { createProviders } from "./providers.ts";
import { createSignInServer } from "./server.ts";
import { openStore } from "./store.ts";
import { openTokens } from "./tokens.ts";

const config = readConfig(process.env);
const store = openStore(config.data);
const server = createSignInServer(
  config,
  store,
  await openTokens(config),
  createProviders(config),
);
server.listen(config.port, () => {
  console.log(`Buzz sign-in for ${config.relay} is at ${config.url}. Redirect addresses:`);
  for (const { id } of config.providers) console.log(`  ${config.url}/callback/${id}`);
});
for (const signal of ["SIGINT", "SIGTERM"])
  process.once(signal, () => {
    server.close(() => store.close());
    server.closeIdleConnections();
  });
