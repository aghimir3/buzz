# Buzz sign-in

Lets people into a Buzz relay with a Google account or a Microsoft Entra ID
work account. It is a [NIP-FA](../docs/nips/NIP-FA.md) adapter: the Buzz app
opens its sign-in page in the browser, and it then gives the app short-lived
[NIP-FI](../docs/nips/NIP-FI.md) assertions that the relay checks.

It runs beside the relay, at `https://<your Buzz address>/sign-in`.

## Where the secrets go

Google and Microsoft each give you a client secret. Put it only in
`deploy/compose/sign-in.env` on the server, which git ignores and only this
service reads. On a host that has a secret store, set the same names there
instead. The Buzz app needs neither secret, and neither does the relay.

## Google

1. In the [Google Auth Platform](https://console.cloud.google.com/auth/clients),
   create or pick a project. Set the audience to **External**, or to
   **Internal** if only your own Google Workspace signs in. Only the name, email
   and profile scopes are used, which need no verification.
2. Create a client of type **Web application**, with the authorized redirect URI
   `https://<your Buzz address>/sign-in/callback/google`.
3. Copy the client ID to `GOOGLE_CLIENT_ID` and the client secret to
   `GOOGLE_CLIENT_SECRET`. Google shows the secret only once.
4. Set `GOOGLE_ALLOWED` to who may sign in, separated by commas: Workspace
   domains, such as `example.org`, and single addresses for personal Gmail, such
   as `someone@gmail.com`. An address outside Gmail and Workspace can't sign in,
   because Google doesn't vouch for who holds it now.

## Microsoft Entra ID

1. In the [Entra admin center](https://entra.microsoft.com), open **App
   registrations** and choose **New registration**, for accounts in **this
   organizational directory only**.
2. Under **Authentication**, add the **Web** platform with the redirect URI
   `https://<your Buzz address>/sign-in/callback/microsoft`.
3. Under **Certificates & secrets**, add a client secret. Copy its **Value**
   (not its ID) to `MICROSOFT_CLIENT_SECRET`. Microsoft shows it only once, and
   it expires within 24 months: replace it before then.
4. From **Overview**, copy the application (client) ID to `MICROSOFT_CLIENT_ID`
   and the directory (tenant) ID to `MICROSOFT_TENANT_ID`.

By default any member of a tenant can register an application, but many
companies limit that to administrators. Everyone in the tenant, guests included,
can sign in; to choose people, turn on **Assignment required** for the
application under **Enterprise applications**.

### Teams and Outlook

The Buzz app can let people's agents read their Teams chats and Outlook email.
That uses a second, separate registration, which the app's
[Teams plugin](https://github.com/block/buzz-app/blob/main/src/bundled/teams/README.md#for-admins)
describes. Set its application (client) ID, which isn't a secret, as
`MICROSOFT_APP_CLIENT_ID`. The app then offers both to people who signed in with
Microsoft, who connect them in one click.

This service only passes that ID on, in the `microsoft` field of `/v1/session`.
The app signs in to Microsoft again from the person's own computer and keeps the
token there, so this server can't read anyone's chats or email. Don't add those
permissions to the registration above.

## Start it

```bash
cd deploy/compose
cp sign-in.env.example sign-in.env   # then fill it in
./run.sh start
```

This also starts Caddy, for HTTPS. From then on the relay refuses everyone who hasn't signed in, whatever client
they use. With `BUZZ_REQUIRE_RELAY_MEMBERSHIP=true` in `.env` they also need an
invite; set it to `false` to let everyone who can sign in join. To go back, run
`./run.sh stop`, remove `sign-in.env` and start again.

To try it on your own computer, use [`local.sh`](../deploy/compose/README.md)
instead of `run.sh`. The Buzz address is then `localhost:3443`, which both
Google and Microsoft accept in a redirect URI.

Then [set the sign-in server in the Buzz app's
build](https://github.com/block/buzz-app/blob/main/docs/configuration.md#federated-identity-build-input),
with `apiBasePath` `/sign-in/` and `adapterBase`
`https://<your Buzz address>/sign-in`.

## Manage people

```bash
./run.sh sign-in accounts
./run.sh sign-in block someone@example.org
./run.sh sign-in unblock someone@example.org
./run.sh sign-in unlink someone@example.org
```

- An account keeps the first Buzz identity it signs in with. `unlink` lets
  someone who lost theirs use a new one.
- Removing someone at Google or Microsoft stops their next sign-in, not the
  current one, which lasts `BUZZ_SIGN_IN_SESSION_DAYS` (7 by default). Their
  agents stop 30 days after their last sign-in. `block` ends all of it at once.
- A Google and a Microsoft account are separate, even at the same address.

Back up the `buzz-sign-in-data` volume. It holds who owns which identity, and the
key that signs assertions.

## Develop

Needs Node 24. `npm ci`, then `npm test` and `npm run typecheck`. The tests run
the whole sign-in against a stand-in provider. The relay's settings for this
service are in
[`compose.sign-in.yml`](../deploy/compose/compose.sign-in.yml).
