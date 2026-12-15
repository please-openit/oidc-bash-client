# please-open.it bash oauth2/openid connect wrapper

## Purpose
[please-open.it](https://please-open.it) specializes in authentication and web security, and provides Keycloak as a service.

This bash script is an oauth2 wrapper. You can make any authentication request from command line with the right arguments.

Supported operations are : 

- get oidc server infos
- client credentials
- implicit flow
- authorization code flow
- resource owner password
- auth code exchange
- token exchange
- jwt bearer (jwt authorization grant)
- refresh token
- end session
- RP-initiated logout (OpenID Connect)
- dynamic client registration and management (RFC 7591, RFC 7592)
- resource indicators (RFC 8707) and rich authorization requests (RFC 9396)
- token introspection
- token revocation (RFC 7009)
- pushed authorization request / PAR (RFC 9126)
- DPoP, sender-constrained tokens (RFC 9449)
- client authentication : client_secret_post, client_secret_basic, client_secret_jwt, private_key_jwt (RFC 7523)
- mutual TLS client authentication and certificate-bound tokens (RFC 8705)
- user infos
- decode and verify a JWT (signature with the server keys, exp, nbf, iss)
- device code
- poll token
- device flow, with automatic polling (RFC 8628)

Use it as a guide for oauth2/openid connect discovery or in any testing/integration process. Script is totally stateless, save the output of a command in variables to reuse tokens.

## Install

You need curl, jq and netcat installed (and openssl for DPoP).

Note : on Debian, install netcat-openbsd version

```
apt-get install netcat-openbsd
```

## Quick tour Using Google

### Discovery document

Google is an OpenIdConnect provider, you can get the [discovery document](https://developers.google.com/identity/protocols/oauth2/openid-connect#discovery) at https://accounts.google.com/.well-known/openid-configuration

```
./oidc-client.sh --operation get_oidc_server_infos --openid-endpoint https://accounts.google.com/.well-known/openid-configuration
```

![img/google_1.png](img/google_1.png)

### Get a new token

*Using authorization_code_grant process, a standard for the web supported by all providers, you can get a new token from an authorization_code. To get a new authorization_code, 

```
./oidc-client.sh --operation authorization_code_grant --client-id 947227895516-68tp60nti613r42u41bch5vesr5iqpbi.apps.googleusercontent.com --openid-endpoint https://accounts.google.com/.well-known/openid-configuration --redirect-uri http://127.0.0.1:8080 --scope email
```

Then the console shows : 

```
OPEN THIS URI IN YOUR WEB BROWSER
https://accounts.google.com/o/oauth2/v2/auth?client_id=947227895516-68tp60nti613r42u41bch5vesr5iqpbi.apps.googleusercontent.com&scope=email&response_type=code&response_mode=fragment&redirect_uri=http://127.0.0.1:8080
-- LISTENING ON PORT 8080 FOR A REDIRECT
```

> ✅ Add `--state` (default: "foobar") to the end of the command above to
> provide a state and/or `--nonce` (default: today's date in UNIX time) to add a
> nonce. You can also provide a custom state/nonce by adding a string after
> `--state` or `--nonce`.

Open your web browser and paste the URI shown in the console. You will have a login screen then a consent screen. Afterthat, redirect process will show a page from 127.0.0.1:8080 with all given data. Get your authorization code.

Second step is exchanging an authorization_code for a token. The operation "auth_code" is designed for : 

```
./oidc-client.sh --operation auth_code --client-id 947227895516-68tp60nti613r42u41bch5vesr5iqpbi.apps.googleusercontent.com --client-secret ****************** --openid-endpoint https://accounts.google.com/.well-known/openid-configuration --redirect-uri http://127.0.0.1:8080 --authorization-code 4/0AH1T7cXxcNot62nDDUspvbINZ6vP3Qk9oEiy6xhJmuRbIIdJw65LdOc2QPWKO8qaHTQ67g1qg96mjS5R9dWVFs
```

> ✅ If you provided `--state` and `--nonce` earlier, make sure to provide them
> to `auth_code`. Otherwise, the token exchange will fail.

![img/google_token.png](img/google_token.png)

### User infos

using the access_token we got previously : 

![img/google_user_infos.png](img/google_user_infos.png)

## Build for Keycloak ?

Of course ! Keycloak has its own discovery document (for a realm) with the "OpenID Endpoint Configuration" link. Keycloak supports all operations of this bash script, please refer to the documentation links for each operation below.

Feel free to test it with a realm you can get at [https://realms.please-open.it](https://realms.please-open.it).

## Filter

Each operation output some formatted JSON code. By using --field argument, you can filter the output with JQ [grammar](https://jqplay.org/).

## Resource indicators and rich authorization requests

[https://datatracker.ietf.org/doc/html/rfc8707](https://datatracker.ietf.org/doc/html/rfc8707) and [https://datatracker.ietf.org/doc/html/rfc9396](https://datatracker.ietf.org/doc/html/rfc9396)

These parameters are added to the authorization request (in the URL, or in the PAR request with `--enable-par`), to the device authorization request and to every token request (client_credentials, resource_owner_password_grant, refresh_token, jwt_bearer, token_exchange, auth_code, poll_token).

--resource URI (can be repeated) : the protected resource(s) the token is for

--authorization-details JSON or @FILE : a JSON array of authorization details objects

```
./oidc-client.sh --operation client_credentials --openid-endpoint $OIDC --client-id $ID --client-secret $SECRET \
  --resource https://api.example.com \
  --authorization-details '[{"type":"payment_initiation","instructedAmount":{"currency":"EUR","amount":"12.50"}}]'
```

## Client authentication

[https://openid.net/specs/openid-connect-core-1_0.html#ClientAuthentication](https://openid.net/specs/openid-connect-core-1_0.html#ClientAuthentication)

By default, `client_id` and `client_secret` are sent in the request body (`client_secret_post`), except for token_introspect which uses `client_secret_basic`. Use `--client-auth` to choose another method, for every operation calling the authorization server (token, PAR, device, introspection, revocation, end session).

--client-auth METHOD :

- `client_secret_post` : id and secret in the body
- `client_secret_basic` : HTTP Basic authentication
- `client_secret_jwt` : a JWT signed with the client secret (HS256), RFC 7523
- `private_key_jwt` : a JWT signed with the client private key (RS256, ES256, ES384 or ES512 depending on the key), RFC 7523
- `none` : public client, only `client_id` is sent

--client-key FILE : PEM private key (RSA or EC), for `private_key_jwt`

--client-key-id KID (optionnal) : `kid` header of the assertion, if the server has several keys for the client

--client-assertion-alg ALG (optionnal) : HS256/384/512, RS256/384/512, PS256/384/512, ES256/384/512

--client-assertion-aud AUD (optionnal) : audience of the assertion, the token endpoint by default (some servers expect the issuer)

```
./oidc-client.sh --operation client_credentials --openid-endpoint $OIDC --client-id $ID --client-auth private_key_jwt --client-key ./client.pem
```

On Keycloak, choose "Signed JWT" (private_key_jwt) or "Signed JWT with client secret" (client_secret_jwt) in the client credentials tab, and import the public key or certificate.

## Mutual TLS (RFC 8705)

[https://datatracker.ietf.org/doc/html/rfc8705](https://datatracker.ietf.org/doc/html/rfc8705)

All requests can be sent with a client certificate. The server can use it to authenticate the client (`tls_client_auth` with a CA-issued certificate, `self_signed_tls_client_auth` with a registered self-signed certificate), and to bind tokens to the certificate (an alternative to DPoP).

--client-cert FILE : client certificate (PEM)

--client-cert-key FILE : client certificate private key (PEM)

--cacert FILE (optionnal) : CA certificate to verify the server

--client-auth tls_client_auth or self_signed_tls_client_auth : only `client_id` is sent, the certificate authenticates the client. The certificate can also be combined with any other `--client-auth` method, just for certificate-bound tokens.

With a client certificate, endpoints are read from `mtls_endpoint_aliases` in the discovery document when the server publishes them.

```
./oidc-client.sh --operation client_credentials --openid-endpoint $OIDC --client-id $ID --client-auth tls_client_auth --client-cert ./client.pem --client-cert-key ./client.key
```

On Keycloak, choose "X509 Certificate" as client authenticator, and enable "OAuth 2.0 Mutual TLS Certificate Bound Access Tokens" in the client advanced settings. Keycloak must be configured to request client certificates.

## DPoP (RFC 9449)

[https://datatracker.ietf.org/doc/html/rfc9449](https://datatracker.ietf.org/doc/html/rfc9449)

DPoP binds tokens to a key owned by the client : a stolen access_token or refresh_token is useless without the private key. Each request carries a `DPoP` header, a JWT (ES256) signed with this key, containing the HTTP method (`htm`), the URL (`htu`) and, for a protected resource, the hash of the access token (`ath`).

Add `--enable-dpop` to any of these operations : client_credentials, resource_owner_password_grant, refresh_token, jwt_bearer, token_exchange, authorization_code_grant (with or without `--enable-par`), auth_code, poll_token, user_info, end_session.

--enable-dpop

--dpop-key FILE (optionnal, default `./dpop-key.pem`) : EC P-256 private key. Generated if the file does not exist. The script is stateless, so **reuse the same key** for every call made with a given token (refresh, user_info...).

--dpop-nonce NONCE (optionnal) : if the server answers `use_dpop_nonce` with a `DPoP-Nonce` header, the script automatically retries once with this nonce (and prints it on stderr).

With `authorization_code_grant`, the code is bound to the key : with a `dpop_jkt` parameter in the authorization URL, or with a DPoP proof on the PAR request when `--enable-par` is used. For `user_info` and `end_session`, the `Authorization` header uses the `DPoP` scheme instead of `Bearer`.

```
./oidc-client.sh --operation client_credentials --openid-endpoint $OIDC --client-id $ID --client-secret $SECRET --enable-dpop --dpop-key ./my-key.pem
```

On Keycloak, enable "Require DPoP bound tokens" in the client advanced settings (available in recent Keycloak versions).

### dpop_proof

Print a DPoP proof, to call any API with curl :

--htu (URL of the request, query and fragment are removed)

--htm (optionnal, default GET)

--access-token (optionnal, adds the `ath` claim)

--dpop-key, --dpop-nonce

```
curl -H "Authorization: DPoP $AT" \
     -H "DPoP: $(./oidc-client.sh --operation dpop_proof --htm GET --htu https://api.example.com/me --access-token $AT --dpop-key ./my-key.pem)" \
     https://api.example.com/me
```

### dpop_jkt

Print the JWK thumbprint (RFC 7638) of the DPoP key. It must match the `cnf.jkt` claim of a DPoP bound token (see token_introspect).

--dpop-key

## Operations

### get_oidc_server_infos

[https://openid.net/specs/openid-connect-discovery-1_0.html](https://openid.net/specs/openid-connect-discovery-1_0.html)

Get oauth2 and openid connect endpoint locations using the discovery document.

--openid-endpoint

### client_credentials

[https://www.mathieupassenaud.fr/oauth-backend/](https://www.mathieupassenaud.fr/oauth-backend/)

Perform client_credentials authentication request.

--openid-endpoint OR --token-endpoint

--client-id

--client-secret

### resource_owner_password_grant

[https://oauthlib.readthedocs.io/en/latest/oauth2/grants/password.html](https://oauthlib.readthedocs.io/en/latest/oauth2/grants/password.html)

Make an authentication request with client credentials and user credentials.

--openid-endpoint OR --token-endpoint

--client-id

--client-secret (optionnal in case of public client)

--username

--password

--scope

### end_session

Just log out the user by revoking tokens

--openid-endpoint OR --end-session-endpoint

--access-token

--refresh-token

--client-id

--client-secret (optionnal if client is public)

### rp_initiated_logout

[https://openid.net/specs/openid-connect-rpinitiated-1_0.html](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)

Standard OpenID Connect logout : shows the end session URI to open in your web browser, so the user session is closed on the server (end_session is a Keycloak specific backchannel logout with the refresh token). If the post logout redirect URI is local (`http://localhost:PORT` or `http://127.0.0.1:PORT`), the script waits for the redirect and checks the state.

--openid-endpoint OR --end-session-endpoint

--client-id

--id-token (optionnal, recommended) : sent as `id_token_hint`

--post-logout-redirect-uri (optionnal) : must be registered for the client

--state [STATE] (optionnal)

--logout-hint (optionnal)

```
./oidc-client.sh --operation rp_initiated_logout --openid-endpoint $OIDC --client-id $ID --id-token $IDT --post-logout-redirect-uri http://localhost:8080 --state
```

### refresh_token

Renew an access_token using a refresh_token

--openid-endpoint OR --token-endpoint

--client-id

--client-secret (optionnal if client is public)

--refresh-token

### token_exchange

[https://www.mathieupassenaud.fr/token-exchange-keycloak/](https://www.mathieupassenaud.fr/token-exchange-keycloak/)

[https://datatracker.ietf.org/doc/html/rfc8693](https://datatracker.ietf.org/doc/html/rfc8693)

Perform a token_exchange operation (RFC 8693)

--openid-endpoint OR --token-endpoint

--client-id

--client-secret

--subject-token (or --access-token) : the token to exchange

--subject-token-type (optionnal, default `access_token`) : `access_token`, `refresh_token`, `id_token`, `jwt`, `saml1`, `saml2` or a full URN

--requested-token-type (optionnal) : same values

--audience (optionnal, can be repeated) : the client(s) the new token is for

--scope (optionnal)

--actor-token and --actor-token-type (optionnal) : delegation, the actor acting on behalf of the subject

Keycloak extensions :

--issuer (optionnal) : `subject_issuer`, the identity provider alias of an external token

--requested-subject (optionnal) : impersonation, the user to get a token for

--requested-issuer (optionnal) : the identity provider alias to get a stored external token from

```
./oidc-client.sh --operation token_exchange --openid-endpoint $OIDC --client-id gateway --client-secret $SECRET --access-token $AT --audience backend-api
```

### jwt_bearer

[https://www.keycloak.org/securing-apps/jwt-authorization-grant](https://www.keycloak.org/securing-apps/jwt-authorization-grant)

Exchange a signed JWT assertion (RFC 7523, grant_type `urn:ietf:params:oauth:grant-type:jwt-bearer`) for an access_token. The assertion is a JWT signed by a trusted external identity provider (claims: iss, sub, aud, exp, iat, jti). You must build and sign it yourself, then pass it with --assertion.

--openid-endpoint OR --token-endpoint

--client-id

--client-secret (optionnal if client is public)

--assertion (the signed JWT)

--scope (optionnal)

### implicit_grant

[https://docs.microsoft.com/en-us/azure/active-directory/develop/v2-oauth2-implicit-grant-flow](https://docs.microsoft.com/en-us/azure/active-directory/develop/v2-oauth2-implicit-grant-flow)

FOR LEGACY APPLICATIONS ONLY

Initiate a connection by showing an URL you have to open using your local web browser.

Then, a local web server (using netcat) will respond with a single page showing tokens returned by the authentication server in the redirect_uri.

By default, redirect URI has to be http://127.0.0.1:8080, you can have your own web server for this usage.

--openid-endpoint OR --authorization-endpoint

--client-id

--redirect-uri

--scope

### authorization_code_grant

[https://docs.microsoft.com/en-us/azure/active-directory/develop/v2-oauth2-auth-code-flow](https://docs.microsoft.com/en-us/azure/active-directory/develop/v2-oauth2-auth-code-flow)

Initiate a connection by showing an URL you have to open using your local web browser.

Then, a local web server (using netcat) will respond with a single page showing the authorization_code returned by the authentification server in the redirect_uri.

By default, redirect URI has to be http://127.0.0.1:8080, you can have your own web server for this usage.

--openid-endpoint OR --authorization-endpoint

--client-id

--redirect-uri

--scope

--state [STATE] (default: "foobar")

--nonce [NONCE] (default: `date +%s`)

--enable-pkce (optionnal, PKCE flow RFC 7636)

--enable-par (optionnal, Pushed Authorization Request RFC 9126)

With `--enable-par`, the authorization request parameters are first POSTed to the pushed authorization request endpoint, and the browser is then redirected using only `client_id` and the returned `request_uri`. Combines with `--enable-pkce`, `--state` and `--nonce`. Endpoint is discovered from `--openid-endpoint`, or set it explicitly with `--pushed-authorization-request-endpoint`.

### auth_code

Change an authorization_code to a token

--openid-endpoint OR --token-endpoint

--client-id

--client-secret (optionnal for public clients)

--redirect-uri

--state [STATE] (default: "foobar")

--nonce [NONCE] (default: `date +%s`)

### token_introspect

[https://www.oauth.com/oauth2-servers/token-introspection-endpoint/](https://www.oauth.com/oauth2-servers/token-introspection-endpoint/)

Get details about a token

--openid-endpoint OR --token-introspection-endpoint

--client-id

--client-secret

--access-token

### revoke

[https://datatracker.ietf.org/doc/html/rfc7009](https://datatracker.ietf.org/doc/html/rfc7009)

Revoke an access_token or a refresh_token. A successful revocation returns an empty HTTP 200 response (no output).

--openid-endpoint OR --revocation-endpoint

--client-id

--client-secret (optionnal if client is public)

--token (the access_token or refresh_token to revoke)

--token-type-hint (optionnal : access_token or refresh_token)

### user_info

Get all user informations

--openid-endpoint OR --userinfo-endpoint

--access-token

### register_client

[https://datatracker.ietf.org/doc/html/rfc7591](https://datatracker.ietf.org/doc/html/rfc7591)

Register a new client (dynamic client registration). The response contains the `client_id`, the `client_secret` if any, and the `registration_client_uri` and `registration_access_token` used to manage the client afterwards.

--openid-endpoint OR --registration-endpoint

--client-metadata JSON or @FILE (optionnal) : client metadata (redirect_uris, grant_types, jwks...)

--client-name, --redirect-uri, --scope, --client-auth (optionnal) : added to the metadata (client_name, redirect_uris, scope, token_endpoint_auth_method)

--initial-access-token (optionnal) : required by most servers, on Keycloak create one in Clients > Initial access token

```
./oidc-client.sh --operation register_client --openid-endpoint $OIDC --initial-access-token $IAT --client-name "my cli" --redirect-uri http://localhost:8080
```

### get_client_registration, update_client_registration, delete_client_registration

[https://datatracker.ietf.org/doc/html/rfc7592](https://datatracker.ietf.org/doc/html/rfc7592)

Read, update (the whole metadata is replaced) or delete a client registered with register_client.

--registration-client-uri

--registration-access-token

--client-id, --client-metadata, --client-name, --redirect-uri, --scope, --client-auth (for update_client_registration)

### decode_token

Decode a JWT (access_token, id_token, logout token...) and print its header and payload. Nothing is verified. For an encrypted token (JWE), only the header is shown.

--token (or --access-token)

```
./oidc-client.sh --operation decode_token --token $AT --field .payload.exp
```

### verify_token

Verify the signature of a JWT with the keys published by the server (`jwks_uri`), then `exp`, `nbf` and `iss`. Prints a JSON report, the exit code is 1 if the token is not valid.

Supported algorithms : RS256/384/512, PS256/384/512, ES256/384/512, EdDSA (Ed25519), and HS256/384/512 with --client-secret. The key is chosen with the `kid` of the token, from its `x5c` certificate or its RSA/EC/OKP parameters.

--token (or --access-token)

--openid-endpoint OR --jwks-uri

--issuer (optionnal, read from the discovery document with --openid-endpoint)

--client-secret (for HS* tokens)

```
./oidc-client.sh --operation verify_token --openid-endpoint $OIDC --token $AT
```

### device_code

Initiate a device_code flow

--openid-endpoint OR --device-authorization-endpoint

--client-id

--client-secret (or `--client-auth none` for a public client)

--scope (optionnal)

### poll_token

Get a token (poll operation, renew if necessary), IE for a device_code flow

--openid-endpoint OR --token-endpoint

--client-id

--client-secret (or `--client-auth none` for a public client)

--device-code

--wait (optionnal) : poll until the user has logged in, following `authorization_pending` and `slow_down` answers (RFC 8628)

--interval SECONDS (optionnal, default 5) : polling interval with --wait

### device_flow

[https://datatracker.ietf.org/doc/html/rfc8628](https://datatracker.ietf.org/doc/html/rfc8628)

The whole device flow in one command : the device authorization request, then the URI and user code to open in a browser are printed (on stderr), and the token endpoint is polled at the interval given by the server until the user logs in, denies the request or the code expires. The token response is printed on stdout.

--openid-endpoint OR --device-authorization-endpoint and --token-endpoint

--client-id

--client-secret (or `--client-auth none` for a public client)

--scope (optionnal)

```
./oidc-client.sh --operation device_flow --openid-endpoint $OIDC --client-id my-cli --client-auth none --scope openid
```
