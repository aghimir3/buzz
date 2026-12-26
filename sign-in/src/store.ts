/** Accounts, their Buzz keys, sessions and agents, in one SQLite file. Tokens
 * and codes are stored only as SHA-256 digests. Times are Unix seconds. */
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { ProviderId } from "./config.ts";

export type Account = {
  /** The assertion `sub`: random, so it says nothing about the person. */
  id: string;
  provider: ProviderId;
  subject: string;
  email: string;
  /** The one Buzz key this account uses. */
  pubkey: string | null;
  blocked: number;
  last_sign_in: number;
};
export type Login = {
  id: string;
  browser: string;
  return_to: string;
  challenge: string;
  choose_account: number;
  provider: ProviderId | null;
  verifier: string | null;
  nonce: string | null;
};
export type Session = Account & { expires_at: number };
export type Agent = { pubkey: string; account: string; owner: string; revoked: number };

/** An owner's agents work this long after the owner last signed in. */
export const AGENT_SECONDS = 30 * 86_400;
const LOGIN_SECONDS = 600;
const CODE_SECONDS = 120;
/** Longer than a proof's `created_at` stays acceptable (120 s each way). */
const PROOF_SECONDS = 300;

export const now = () => Math.floor(Date.now() / 1000);
export const secret = () => randomBytes(32).toString("base64url");
export const digest = (value: string) =>
  createHash("sha256").update(value).digest("base64url");

export type Store = ReturnType<typeof openStore>;

export function openStore(directory: string) {
  const db = new DatabaseSync(join(directory, "sign-in.db"), { timeout: 5000 });
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    CREATE TABLE IF NOT EXISTS accounts (
      id TEXT PRIMARY KEY,
      provider TEXT NOT NULL,
      subject TEXT NOT NULL,
      email TEXT NOT NULL,
      pubkey TEXT UNIQUE,
      blocked INTEGER NOT NULL DEFAULT 0,
      last_sign_in INTEGER NOT NULL,
      UNIQUE (provider, subject)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS logins (
      id TEXT PRIMARY KEY,
      browser TEXT NOT NULL,
      return_to TEXT NOT NULL,
      challenge TEXT NOT NULL,
      choose_account INTEGER NOT NULL,
      provider TEXT,
      verifier TEXT,
      nonce TEXT,
      expires_at INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS codes (
      code TEXT PRIMARY KEY,
      challenge TEXT NOT NULL,
      account TEXT NOT NULL REFERENCES accounts (id),
      expires_at INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY,
      account TEXT NOT NULL REFERENCES accounts (id),
      expires_at INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS agents (
      pubkey TEXT PRIMARY KEY,
      account TEXT NOT NULL REFERENCES accounts (id),
      owner TEXT NOT NULL,
      token TEXT UNIQUE,
      revoked INTEGER NOT NULL DEFAULT 0
    ) STRICT;
    CREATE TABLE IF NOT EXISTS proofs (
      id TEXT PRIMARY KEY,
      expires_at INTEGER NOT NULL
    ) STRICT;
  `);
  const get = <T>(sql: string, ...values: (string | number | null)[]) =>
    db.prepare(sql).get(...values) as T | undefined;
  const run = (sql: string, ...values: (string | number | null)[]) =>
    Number(db.prepare(sql).run(...values).changes);
  const transaction = <T>(work: () => T): T => {
    db.exec("BEGIN IMMEDIATE");
    try {
      const result = work();
      db.exec("COMMIT");
      return result;
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }
  };

  return {
    close: () => db.close(),
    prune() {
      for (const table of ["logins", "codes", "sessions", "proofs"])
        run(`DELETE FROM ${table} WHERE expires_at <= ?`, now());
    },

    startLogin(
      login: Pick<Login, "browser" | "return_to" | "challenge" | "choose_account">,
    ) {
      const id = secret();
      run(
        `INSERT INTO logins (id, browser, return_to, challenge, choose_account, expires_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
        id,
        digest(login.browser),
        login.return_to,
        login.challenge,
        login.choose_account,
        now() + LOGIN_SECONDS,
      );
      return id;
    },
    login: (id: string, browser: string) =>
      get<Login>(
        "SELECT * FROM logins WHERE id = ? AND browser = ? AND expires_at > ?",
        id,
        digest(browser),
        now(),
      ),
    /** Records the provider step under way. A later choice replaces it. */
    chooseProvider(id: string, provider: ProviderId, verifier: string, nonce: string) {
      run(
        "UPDATE logins SET provider = ?, verifier = ?, nonce = ? WHERE id = ?",
        provider,
        verifier,
        nonce,
        id,
      );
    },
    /** Takes the provider step, so one answer is used at most once. */
    endProviderStep: (id: string, nonce: string) =>
      run(
        "UPDATE logins SET provider = NULL, verifier = NULL, nonce = NULL WHERE id = ? AND nonce = ?",
        id,
        nonce,
      ) === 1,
    chooseAnotherAccount: (id: string) =>
      run("UPDATE logins SET choose_account = 1 WHERE id = ?", id),
    /** Finishes a login with the person's account, or undefined if blocked. */
    finishLogin(
      login: Login,
      person: Pick<Account, "provider" | "subject" | "email">,
    ): string | undefined {
      return transaction(() => {
        const account = get<Account>(
          `INSERT INTO accounts (id, provider, subject, email, last_sign_in)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT (provider, subject) DO UPDATE SET
             email = excluded.email,
             last_sign_in = iif(blocked, last_sign_in, excluded.last_sign_in)
           RETURNING *`,
          randomUUID(),
          person.provider,
          person.subject,
          person.email,
          now(),
        );
        if (!account || account.blocked) return undefined;
        run("DELETE FROM logins WHERE id = ?", login.id);
        const code = secret();
        run(
          "INSERT INTO codes VALUES (?, ?, ?, ?)",
          digest(code),
          login.challenge,
          account.id,
          now() + CODE_SECONDS,
        );
        return code;
      });
    },

    /** Ends the code whether or not the secret matches. */
    exchange(code: string, handoffSecret: string, seconds: number) {
      return transaction(() => {
        const row = get<{ challenge: string; account: string }>(
          "DELETE FROM codes WHERE code = ? AND expires_at > ? RETURNING *",
          digest(code),
          now(),
        );
        if (row?.challenge !== digest(handoffSecret)) return undefined;
        const token = secret();
        const added = run(
          `INSERT INTO sessions SELECT ?, id, ? FROM accounts WHERE id = ? AND NOT blocked`,
          digest(token),
          now() + seconds,
          row.account,
        );
        return added ? token : undefined;
      });
    },
    session: (token: string) =>
      get<Session>(
        `SELECT accounts.*, sessions.expires_at FROM sessions
         JOIN accounts ON accounts.id = sessions.account
         WHERE token = ? AND expires_at > ? AND NOT blocked`,
        digest(token),
        now(),
      ),
    signOut: (token: string) =>
      run("DELETE FROM sessions WHERE token = ?", digest(token)),

    /** Ties an account to its Buzz key on first use. False when the account
     * has another key, or the key belongs to another account or an agent. */
    bind(account: string, pubkey: string) {
      return transaction(() => {
        const taken = get(
          `SELECT 1 FROM accounts WHERE pubkey = ? AND id <> ?
           UNION SELECT 1 FROM agents WHERE pubkey = ?`,
          pubkey,
          account,
          pubkey,
        );
        if (taken) return false;
        run(
          "UPDATE accounts SET pubkey = ? WHERE id = ? AND pubkey IS NULL",
          pubkey,
          account,
        );
        return !!get(
          "SELECT 1 FROM accounts WHERE id = ? AND pubkey = ? AND NOT blocked",
          account,
          pubkey,
        );
      });
    },
    /** False when this proof was used before. */
    useProof: (id: string) =>
      run(
        "INSERT INTO proofs VALUES (?, ?) ON CONFLICT DO NOTHING",
        id,
        now() + PROOF_SECONDS,
      ) === 1,

    /** A new grant for an agent of `account`, whose key is `owner`; replaces
     * any earlier one. Undefined when the agent can't be this owner's. */
    enrollAgent(account: string, owner: string, pubkey: string) {
      return transaction(() => {
        if (get("SELECT 1 FROM accounts WHERE pubkey = ?", pubkey)) return undefined;
        const token = secret();
        const added = run(
          `INSERT INTO agents (pubkey, account, owner, token)
           SELECT ?, id, pubkey, ? FROM accounts
           WHERE id = ? AND pubkey = ? AND NOT blocked
           ON CONFLICT (pubkey) DO UPDATE SET token = excluded.token
             WHERE account = excluded.account AND owner = excluded.owner AND NOT revoked`,
          pubkey,
          digest(token),
          account,
          owner,
        );
        return added ? token : undefined;
      });
    },
    agentByGrant: (token: string) =>
      get<Agent>(
        `SELECT agents.* FROM agents JOIN accounts ON accounts.id = agents.account
         WHERE token = ? AND NOT revoked AND NOT blocked
           AND accounts.pubkey = agents.owner AND last_sign_in > ?`,
        digest(token),
        now() - AGENT_SECONDS,
      ),
    /** False when this account never enrolled the agent. */
    revokeAgent: (account: string, pubkey: string) =>
      run(
        "UPDATE agents SET revoked = 1, token = NULL WHERE pubkey = ? AND account = ?",
        pubkey,
        account,
      ) === 1,

    accounts: () =>
      db.prepare("SELECT * FROM accounts ORDER BY email").all() as Account[],
    /** Ends every session and grant; the next access needs a new sign-in. */
    endAccess(account: string) {
      transaction(() => {
        run("UPDATE agents SET token = NULL WHERE account = ?", account);
        run("DELETE FROM sessions WHERE account = ?", account);
        run("DELETE FROM codes WHERE account = ?", account);
      });
    },
    block: (account: string) =>
      run("UPDATE accounts SET blocked = 1 WHERE id = ?", account),
    unblock: (account: string) =>
      run("UPDATE accounts SET blocked = 0 WHERE id = ?", account),
    /** Lets the account use a new Buzz key. Its agents stay with the old one. */
    unlink: (account: string) =>
      run("UPDATE accounts SET pubkey = NULL WHERE id = ?", account),
  };
}
