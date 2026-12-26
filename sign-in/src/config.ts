/** Settings, read once at startup from the environment. */

export type ProviderId = "google" | "microsoft";

export type Provider = Readonly<{
  id: ProviderId;
  /** The OpenID Connect issuer, matched exactly in every ID token. */
  issuer: string;
  clientId: string;
  clientSecret: string;
  /** Google only: Workspace domains and full email addresses let in.
   * Microsoft lets in one tenant, which its issuer names. */
  allowed: ReadonlySet<string>;
}>;

export type Config = Readonly<{
  /** The relay, as clients name it: `wss://host[:port]`. */
  relay: string;
  /** This server's public address, without a trailing slash. It is also the
   * issuer in every assertion, so changing it signs everyone out. */
  url: string;
  /** The relay on the private network, for disconnecting people. */
  relayApi: string;
  providers: readonly Provider[];
  /** What the Buzz app connects a Microsoft account's Teams and Outlook with.
   * Public: the app signs in from the person's computer, without a secret. */
  microsoftApp: Readonly<{ tenant_id: string; app_client_id: string }> | undefined;
  sessionSeconds: number;
  data: string;
  port: number;
}>;

/** How long one assertion lasts. The relay's `maximum_assertion_age_seconds`
 * for this issuer must be at least this. */
export const ASSERTION_SECONDS = 3600;

const UUID = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;

export function readConfig(env: Record<string, string | undefined>): Config {
  const value = (name: string) => env[name]?.trim() ?? "";
  const required = (name: string) => {
    if (!value(name)) throw new Error(`Set ${name}.`);
    return value(name);
  };

  const relay = required("RELAY_URL");
  const relayUrl = URL.parse(relay);
  if (relayUrl?.protocol !== "wss:" || relay !== `wss://${relayUrl.host}`)
    throw new Error("RELAY_URL must be wss://host[:port], with nothing after it.");
  const url = value("BUZZ_SIGN_IN_URL") || `https://${relayUrl.host}/sign-in`;
  const parsed = URL.parse(url);
  if (
    parsed?.protocol !== "https:" ||
    url !== `${parsed.origin}${parsed.pathname.replace(/\/$/, "")}`
  )
    throw new Error("BUZZ_SIGN_IN_URL must be https, without a trailing slash.");

  const days = Number(value("BUZZ_SIGN_IN_SESSION_DAYS") || 7);
  if (!Number.isInteger(days) || days < 1 || days > 30)
    throw new Error("BUZZ_SIGN_IN_SESSION_DAYS must be from 1 to 30.");

  const providers = [google(value, required), microsoft(value, required)].filter(
    (provider) => provider !== undefined,
  );
  if (!providers.length)
    throw new Error("Set the Google or the Microsoft settings, or both.");
  return {
    relay,
    url,
    relayApi: required("BUZZ_RELAY_INTERNAL_URL"),
    providers,
    microsoftApp: microsoftApp(value, required),
    sessionSeconds: days * 86_400,
    data: value("BUZZ_SIGN_IN_DATA") || "/data",
    port: Number(value("PORT") || 8080),
  };
}

type Read = (name: string) => string;

function google(value: Read, required: Read): Provider | undefined {
  if (!value("GOOGLE_CLIENT_ID") && !value("GOOGLE_CLIENT_SECRET")) return;
  const allowed = new Set(
    required("GOOGLE_ALLOWED")
      .toLowerCase()
      .split(/[\s,]+/)
      .filter(Boolean),
  );
  // Personal Gmail has no organization, so the domain would match nobody.
  if (allowed.has("gmail.com") || allowed.has("googlemail.com"))
    throw new Error("GOOGLE_ALLOWED: list each Gmail address, not gmail.com.");
  return {
    id: "google",
    issuer: "https://accounts.google.com",
    clientId: required("GOOGLE_CLIENT_ID"),
    clientSecret: required("GOOGLE_CLIENT_SECRET"),
    allowed,
  };
}

function microsoftTenant(required: Read): string {
  const tenant = required("MICROSOFT_TENANT_ID").toLowerCase();
  // "common" and "organizations" would let in every company's accounts.
  if (!UUID.test(tenant))
    throw new Error("MICROSOFT_TENANT_ID must be the Directory (tenant) ID.");
  return tenant;
}

function microsoftApp(value: Read, required: Read): Config["microsoftApp"] {
  const app_client_id = value("MICROSOFT_APP_CLIENT_ID").toLowerCase();
  if (!app_client_id) return;
  if (!UUID.test(app_client_id))
    throw new Error("MICROSOFT_APP_CLIENT_ID must be an Application (client) ID.");
  // One registration for both would give the sign-in server, which holds a
  // secret, the permission to read people's chats and email.
  if (app_client_id === value("MICROSOFT_CLIENT_ID").toLowerCase())
    throw new Error("MICROSOFT_APP_CLIENT_ID must not be MICROSOFT_CLIENT_ID.");
  return { tenant_id: microsoftTenant(required), app_client_id };
}

function microsoft(value: Read, required: Read): Provider | undefined {
  if (!value("MICROSOFT_CLIENT_ID") && !value("MICROSOFT_CLIENT_SECRET")) return;
  const tenant = microsoftTenant(required);
  return {
    id: "microsoft",
    issuer: `https://login.microsoftonline.com/${tenant}/v2.0`,
    clientId: required("MICROSOFT_CLIENT_ID"),
    clientSecret: required("MICROSOFT_CLIENT_SECRET"),
    allowed: new Set(),
  };
}
