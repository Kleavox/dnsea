# dnsea

An add-on for [AdGuard Home](https://github.com/AdguardTeam/AdGuardHome) that
gives the people you invite their own DNS-over-HTTPS address, such as
`https://dns.example.com/dns-query/3f9c…`, on a page with a Copy button, so
nobody has to remember a long ClientID. AdGuard has the pieces (clients with
ClientIDs, Allowed clients) but no way for people to ask and be let in; this
app is that part. It talks to AdGuard only through AdGuard's HTTP API.

dnsea was called adns-enroll before 0.1.0.

- **The admin** is the app's own account: a username, a password and an
  authenticator app, with backup codes. The admin invites people, gives them
  a new address, and revokes them. The admin can also be moved to the sign-in
  provider, and local sign-in turned off (see "Moving the admin to the
  provider").
- **People** sign in through any OpenID Connect provider the admin sets in the
  app (Pawl, Pocket ID, Authentik, Google…). Only someone who comes through an
  invite link gets an address; anyone else is told they have not been invited,
  and nothing about them is kept.
- **An invite** works once, for 1 hour, 24 hours or 3 days (24 hours by
  default). Using it is the approval: the app makes a random 128-bit ClientID,
  adds it to AdGuard as a client and to **Allowed clients**, and shows the
  address. One address per person; every device of theirs uses it.
- Every 10 minutes, and on start, the app checks AdGuard against its own list
  and repairs what drifted.

It only touches what it made: entries in Allowed clients and clients it did
not create are never changed. AdGuard reads an empty Allowed clients list as
"everyone", so when removing an address would leave the list empty, the app
puts `192.0.2.1` there instead, a documentation address no client can have
(RFC 5737). The next address takes its place.

## What it reads from AdGuard

The address is AdGuard's own: every page asks AdGuard's encryption settings
(`GET /control/tls/status`) for the **server name**, and the address is
`https://<server name>/dns-query/<ClientID>`. A port is added only when AdGuard
serves HTTPS itself on a port other than 443. With AdGuard behind a reverse
proxy and its encryption off, set `tls.server_name` in `AdGuardHome.yaml`
(with AdGuard stopped); the app takes it from AdGuard's answer. Whether AdGuard
returns the server name while its encryption is off has not been confirmed
against a running AdGuard. Without a server name, or with AdGuard not
answering, the page says why and shows the ClientID alone, and Settings shows
the same problem under Status.

The person's page shows the address with a Copy button and a QR code, and
folds the setup steps per device (Chrome and Edge, Firefox, Android, iPhone and
iPad). Android's Private DNS takes a hostname, not an address, and when that
hostname fails the phone resolves nothing at all. So the Android section shows
`<ClientID>.<server name>` only when AdGuard's `tls/status` reports, at that
moment, all of: encryption on, DNS-over-TLS on port 853 (`port_dns_over_tls`;
Android uses no other port), a server name, `*.<server name>` among the
certificate's `dns_names`, a verified chain (`valid_chain`) and a `not_after`
still in the future. Two things it cannot read, and you must provide: a
wildcard DNS record `*.<server name>` pointing at AdGuard, and port 853 open to
the phones. Unlike the address, the hostname is visible to the network the
phone uses (its DNS lookup and the TLS server name are not encrypted), so
anyone on that network can learn the person's ClientID; the page says so under
the hostname, and the browser address stays the private choice. Otherwise
Android, like iPhone and iPad, is told to use a browser or an app that takes a
DNS-over-HTTPS address.

The note that the person running the server can see the names looked up shows
while AdGuard's query log is on, or when that setting cannot be read.

## Encryption

Everything the app keeps is in one file, `/data/state.enc`, encrypted with
AES-256-GCM under a key derived from `ENCRYPTION_KEY`: the admin account,
the provider's client secret, people, their ClientIDs and the invites. The
key is never written to `/data`, so a copy of the volume reads nothing
without it. Keep the key in a password manager: **without it the file cannot
be opened**, and the app refuses to start rather than overwrite a file that
does not open with the key it was given.

- Passwords: PBKDF2-HMAC-SHA256, 600,000 iterations, a random salt each.
- Authenticator: standard TOTP (6 digits, 30 seconds); a code works once.
- Backup codes and invite codes: only their hashes are kept.
- **Change Password**, **New Authenticator** and **New Backup Codes** in
  Settings ask for the current password and a current authenticator or backup
  code, which is then used up. A signed-in session, even with the password,
  cannot change a local factor.
- Cookies are encrypted with their own key derived from `ENCRYPTION_KEY`.
  Signed-in sessions last 12 hours from the sign-in. A change in Settings that
  keeps you signed in (a new password, for example) does not add time.
- Ten failed tries from one address lock that address out of setup, the admin
  sign-in and the admin's settings for 15 minutes. An IPv6 address counts
  together with the rest of its /64; an IPv4 address counts alone. A password
  try is counted before its hash runs and taken back when the password is
  right, so wrong passwords sent all at once cannot get more than ten checked.
- Ten wrong authenticator or backup codes within 15 minutes, from any number
  of addresses, stop every check of the admin's codes (the sign-in, **Connect
  OIDC**, **Change Password**, **New Authenticator**, **New Backup Codes**, and
  **Turn On Local Sign-In** under `LOCAL_SIGN_IN`) until fewer than ten of them
  fall within the last 15 minutes. Codes are checked one at a time, so requests
  sent at once cannot get more than ten checked. A right code clears this
  count. The counts are kept in memory, so a restart clears them.

## Configuration

| Variable | Meaning |
| --- | --- |
| `ADGUARD_URL` | AdGuard Home's address, e.g. `http://host.docker.internal:3000` |
| `ADGUARD_USERNAME`, `ADGUARD_PASSWORD` | an AdGuard user for this app |
| `ENCRYPTION_KEY` | 32 random bytes in base64: `openssl rand -base64 32` |
| `PUBLIC_ORIGIN` | this app's own address, e.g. `https://dns.example.com` (https, no path) |
| `TRUSTED_PROXIES` | addresses or ranges of your reverse proxy, comma-separated; their `X-Forwarded-For` is believed for the sign-in limit |
| `DATA_DIR` | data directory, default `/data` |
| `LISTEN` | listen address, default `:8080` |
| `LOCAL_SIGN_IN` | `true` turns the admin's username and password sign-in on again while it is off; empty otherwise (see "Locked out") |

A missing or malformed value stops the app with a line naming it, and so does
a `LOCAL_SIGN_IN` that is neither `true` nor empty. Everything else, the
sign-in provider included, is set in the app. `PUBLIC_ORIGIN` must not change
once people have joined: providers tie the identity they give an app to its
return address.

Without `TRUSTED_PROXIES` the app counts failed sign-ins per connecting
address, and behind a proxy that address is always the proxy's: still safe, but
a stranger could keep the admin out for 15 minutes.

`PAWL_ISSUER`, `PAWL_CLIENT_ID`, `PAWL_CLIENT_SECRET`, `ADMIN_SUBJECTS`,
`ADMIN_EMAILS`, `ACCESS_TEAM`, `ACCESS_AUD`, `DOH_HOST`, `SESSION_KEY` and
`CARD_ADGUARD_TIMEOUT` are no longer read; the log says so, and why, when they
are still set.

## First start

1. Start the container and read its log: it shows
   `setup code: <code> (open https://…/setup)`.
2. Open `/setup`, enter the code, choose a username and a password of at least
   12 characters.
3. Scan the QR code with an authenticator app (or open the link on the phone,
   or type the key), and enter the code it shows.
4. Keep the ten backup codes somewhere safe. They are shown only once.
5. In **Settings → Provider**, register the app with your OpenID Connect
   provider (next section), then fill in the issuer, client ID, client secret
   and the name for the button. The app checks the provider answers before
   saving.
6. In **People → New Invite**, make a link and send it. To get an address for
   yourself, invite yourself and sign in with your provider account.

An invite can carry a note (up to 40 characters, only for you) and an email
address. With an address, only a provider account whose verified email is that
address can use the invite; ASCII upper and lower case letters count as the
same, anything else must match exactly. An invite can be locked only to an
address in ASCII: one with any other character is refused when you make the
invite, and a provider's address with other characters never matches a lock.
The link is shown once, when you make it, and only its hash is kept.

## What the provider must support

dnsea is a confidential client of an OpenID Connect provider. The provider
needs:

- A discovery document at `<issuer>/.well-known/openid-configuration` whose
  `issuer` is the one you enter, which must be an `https://` address. The
  document must name `authorization_endpoint`, `token_endpoint` and
  `jwks_uri`.
- The authorization code flow with PKCE, method `S256`. The app sends it on
  every sign-in, with `state` and `nonce`, and asks for the scopes `openid`,
  `email` and `profile`.
- Client authentication with the client secret in an HTTP Basic header
  (`client_secret_basic`).
- ID tokens signed with `RS256` (a key of at least 2048 bits) or `ES256`. Any
  other algorithm is refused. An ID token must carry `exp` and `iat`.
- `email_verified` set to true for an address to count. Without it the app
  keeps no email for the person, and an invite made for an email address
  cannot be used by that account.
- `auth_time` in the ID token. When the admin signs in, links the provider or
  proves a fresh sign-in, and when a person accepts an invite, the app sends
  `prompt=login` and `max_age=0` and requires `auth_time` to be no earlier than
  a minute before the request. A provider that leaves `auth_time` out can still
  sign in people who already have an address, but cannot be used to accept an
  invite or to sign the admin in.
- Optionally, `authorization_response_iss_parameter_supported` (RFC 9207). When
  the provider says it supports it, a response without `iss` is refused; an
  `iss` that is not the issuer is always refused.
- Optionally, back-channel logout (`backchannel_logout_supported`). Settings
  says when the provider does not advertise it.

The app reads the discovery document once and keeps it until the provider
settings change or the app restarts. When it cannot be read, the app remembers
the failure for 30 seconds: in that time sign-ins, callbacks and back-channel
logouts fail at once, and Settings opens at once without the back-channel
note, instead of each waiting up to 10 seconds for the provider. The first
request after that asks again. Saving the provider
in Settings always asks it again.

### Registering the app

Register dnsea with the provider as a confidential web application with these
addresses (Settings → Provider shows both, with a Copy button):

| Address | Value |
| --- | --- |
| Return address (redirect URI) | `PUBLIC_ORIGIN/auth/callback` |
| Back-channel logout address, optional | `PUBLIC_ORIGIN/auth/backchannel` |

When the provider sends a back-channel logout, the sessions it names here
end: the session with the `sid` in the logout token or, when the token has no
`sid`, every session of its `sub`. If the token carries the `sub` of the
admin's linked account, every admin session ends, local ones too; a token with
only a `sid` ends just the session with that `sid`. Without back-channel
logout, sessions end after 12 hours or when someone signs out here.

## Moving the admin to the provider

The admin can sign in through the provider with the same account that signs
people in, and then turn the username and password off. There are four states,
and **Settings → Admin Sign-In** shows the current one as "In Use":

- **Local Only**: username, password and authenticator code. Where it starts.
- **Local and Provider**: both work.
- **Provider Only**: only the provider. Passwords and codes cannot sign in.
- **Provider Only, local sign-in forced on by LOCAL_SIGN_IN**: the variable has
  turned local sign-in back on (see "Locked out").

To move:

1. Save the provider in **Settings → Provider**.
2. In **Settings → Admin Sign-In**, press **Connect OIDC**, with your current password and an authenticator or
   backup code. Then sign in at your provider with the account that should be
   the admin. That account is now linked, and every other session is signed
   out.
3. To turn local sign-in off, press **Turn Off Local Sign-In**. The app has you
   sign in again at the provider; within 5 minutes of that, enter your password
   and confirm. Every other session is signed out.

**Turn On Local Sign-In** reverses step 3, after a fresh provider sign-in and
the password. **Disconnect OIDC** removes the link, with the password, and is
there only while local sign-in is on. While local sign-in is off, a new issuer,
client ID or secret is saved as a waiting change: nothing changes until you
press **Connect OIDC** to sign in to the new provider, or **Discard** it.
Turning local sign-in back on discards a waiting change too.

The client secret field can stay empty to keep the saved secret only while the
issuer and client ID stay the same. A new issuer or client ID needs its secret
typed again, so a saved secret is never sent to another provider.

## Locked out

If the provider is gone and local sign-in is off, set `LOCAL_SIGN_IN=true` in
the container's environment and start it again. The admin sign-in then takes
the username, password and authenticator code again, and Settings says why.
Fix the provider, or press **Turn On Local Sign-In** (password and
authenticator or backup code) to keep local sign-in, then remove the variable.
If local sign-in stays off, sign in once through the provider before you
remove `LOCAL_SIGN_IN`: a wrong client secret saved during the recovery would
otherwise leave no way in once the variable is gone.

If the password or the authenticator is lost, run, in the container:

```sh
docker exec <container> /dnsea reset-admin
```

It removes the admin account: the provider link and the setting that turned
local sign-in off go with the account, and so does a waiting provider change,
while people, invites, the provider and every address stay. Open `/setup`
again; the app writes a new setup code to its log.

The app can stay up: it reads the data file on every request, so it sees the
reset at once. The two processes do not lock each other, though, so a change
the app saves in the very same moment can overwrite the reset. If `/setup` does
not open, run the command again.

## AdGuard user

Give the app its own AdGuard user, so its password can be changed without
touching yours. Make a bcrypt hash (the command asks for the password, so it
stays out of your shell history):

```sh
htpasswd -nB enroll
```

Add it under `users:` in `AdGuardHome.yaml` and restart AdGuard Home:

```yaml
users:
  - name: admin
    password: $2y$10$…
  - name: enroll
    password: $2y$05$…
```

## Running it

One container, Go standard library only, pages rendered on the server. It
runs as a non-root user with a read-only root filesystem; only `/data` is
written. It needs to reach AdGuard's web port and your OpenID Connect
provider, and nothing else.

A compose file with AdGuard on the host network and Caddy in front:

```yaml
services:
  dnsea:
    image: ghcr.io/kleavox/dnsea:0.1.0
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    ports:
      - 127.0.0.1:8080:8080
    extra_hosts:
      - host.docker.internal:host-gateway
    environment:
      ADGUARD_URL: http://host.docker.internal:3000
      ADGUARD_USERNAME: enroll
      ADGUARD_PASSWORD: ${ADGUARD_PASSWORD}
      ENCRYPTION_KEY: ${ENCRYPTION_KEY}
      PUBLIC_ORIGIN: https://dns.example.com
      TRUSTED_PROXIES: 172.30.53.1
    volumes:
      - data:/data
    networks: [dnsea]

networks:
  dnsea:
    ipam:
      config:
        - subnet: 172.30.53.0/24

volumes:
  data:
```

The fixed subnet makes two things exact: the proxy's address as the app sees
it (the network's gateway, `172.30.53.1`), and the firewall rule that lets the
app reach AdGuard's port on the host. With ufw:

```sh
sudo ufw allow from 172.30.53.0/24 to any port 3000 proto tcp
```

The Caddy site:

```
dns.example.com {
	reverse_proxy 127.0.0.1:8080
}
```

### Behind Cloudflare

The failure limit counts per visitor address (an IPv6 visitor per /64), so
the app has to see the visitor's address, not the proxy's. It reads
`X-Forwarded-For` from the right: it skips every hop that is in
`TRUSTED_PROXIES` and takes the first one that is not. A value a visitor
forges lies to the left of the real one and is never reached.

- **Caddy alone** sets `X-Forwarded-For` to the visitor. `TRUSTED_PROXIES` is
  Caddy's address as the container sees it (the gateway above).
- **Cloudflare in front of Caddy** adds a hop. By default Caddy does not
  trust Cloudflare, so it replaces the header with the address of the
  Cloudflare server that connected, and failures are counted per Cloudflare
  address: ten failures from anyone behind the same one lock the others behind
  it out of the admin sign-in. To get the visitor, do both:
  1. In Caddy, add Cloudflare's ranges to `trusted_proxies` (the global
     `servers` option; Caddy has no built-in Cloudflare list, so you write the
     ranges or add a module) so that Caddy keeps Cloudflare's header and
     appends to it. Check your Caddy version's documentation for how it
     treats the header of a trusted client.
  2. In dnsea, list Caddy's address and Cloudflare's ranges in
     `TRUSTED_PROXIES`, so that the app skips Cloudflare's hop as well.

Cloudflare publishes its ranges at <https://www.cloudflare.com/ips/>. They
change rarely, and the lists in both places need to follow them.

## Development

```sh
gofmt -l .
go vet ./...
go test ./...
```

Releases come from `VERSION`. A push to `main` that changes the code checks
whether the tag `v<VERSION>` exists; if not, it tests, builds and pushes
`ghcr.io/kleavox/dnsea:<VERSION>` and `:latest` for linux/amd64 and
linux/arm64, then tags the commit and publishes a GitHub release. Without a
bumped `VERSION` nothing is released.
