/** Who can sign in, for the person running the server. */
import { readConfig } from "./config.ts";
import { openStore } from "./store.ts";
import { openTokens } from "./tokens.ts";

const USAGE = `Usage: node src/admin.ts <command>

  accounts          List everyone who has signed in
  block <email>     Sign someone out everywhere, with their agents, and keep them out
  unblock <email>   Let them sign in again
  unlink <email>    Let them use a new Buzz identity, for example after losing the old one

With both a Google and a Microsoft account at one address, name one as
google:<email> or microsoft:<email>.`;

const [command, who] = process.argv.slice(2);
const config = readConfig(process.env);
const store = openStore(config.data);

function account() {
  const [, provider, email] = /^(?:(google|microsoft):)?(.+)$/.exec(who ?? "") ?? [];
  const found = store
    .accounts()
    .filter(
      (candidate) =>
        candidate.email.toLowerCase() === email?.toLowerCase() &&
        (!provider || candidate.provider === provider),
    );
  const [only, other] = found;
  if (!only) throw new Error(`Nobody has signed in as ${who}.`);
  if (other) throw new Error(`${who} has two accounts. Name one, as google:${email}.`);
  return only;
}

/** Running the command again finishes a disconnect that failed. */
async function disconnect(pubkey: string | null) {
  if (pubkey) await (await openTokens(config)).disconnect(pubkey);
}

try {
  if (command === "accounts") {
    for (const { provider, email, pubkey, blocked, last_sign_in } of store.accounts())
      console.log(
        [
          `${provider}:${email}`,
          blocked ? "blocked" : "allowed",
          `last sign-in ${new Date(last_sign_in * 1000).toISOString()}`,
          pubkey ?? "no Buzz identity yet",
        ].join("\t"),
      );
  } else if (command === "block" && who) {
    const { id, pubkey } = account();
    store.block(id);
    store.endAccess(id);
    await disconnect(pubkey);
    console.log(`${who} is blocked.`);
  } else if (command === "unblock" && who) {
    store.unblock(account().id);
    console.log(`${who} can sign in again.`);
  } else if (command === "unlink" && who) {
    const { id, pubkey } = account();
    store.endAccess(id);
    // Before unlinking, so that running this again can retry it.
    await disconnect(pubkey);
    store.unlink(id);
    console.log(`${who} can use a new Buzz identity.`);
  } else {
    console.error(USAGE);
    process.exitCode = 1;
  }
} catch (error) {
  console.error(error instanceof Error ? error.message : error);
  process.exitCode = 1;
} finally {
  store.close();
}
