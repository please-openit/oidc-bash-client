#!/bin/bash

HTTP_PORT=8080
DPOP_KEY=./dpop-key.pem

# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

# Every HTTP call goes through curl with the TLS options : client certificate
# for mTLS (RFC 8705) and custom CA, given with --client-cert, --client-cert-key, --cacert
CURL_TLS=()
function curl {
  command curl "${CURL_TLS[@]}" "$@"
}

# discover FIELD : read an endpoint from the discovery document. With a client
# certificate, the mTLS endpoint alias is preferred (RFC 8705 section 5).
function discover {
  local filter=".$1"
  [ -n "$CLIENT_CERT" ] && filter=".mtls_endpoint_aliases.$1 // .$1"
  curl -sS $OPENID_ENDPOINT | jq -r "$filter"
}

# ---------------------------------------------------------------------------
# JWT / JWS helpers
# ---------------------------------------------------------------------------

function b64url {
  base64 | tr -d '=\n' | tr '/+' '_-'
}

function urlencode {
  jq -rn --arg v "$1" '$v|@uri'
}

# der_ecdsa_to_raw SIZE : convert a DER ECDSA signature (stdin) to raw r||s,
# SIZE bytes each, as required by JWS (RFC 7518 section 3.4)
function der_ecdsa_to_raw {
  local hexlen=$(( $1 * 2 ))
  openssl asn1parse -inform DER 2>/dev/null \
    | awk -F: '/INTEGER/{print $NF}' \
    | while read i; do printf "%0${hexlen}s" "$i" | tr ' ' 0 | tail -c $hexlen; done \
    | xxd -r -p
}

# jws_sign ALG KEY : sign stdin with a private key file (RS/PS/ES) or a secret (HS),
# print the base64url signature
function jws_sign {
  local alg=$1 key=$2
  case "$alg" in
    HS256|HS384|HS512) openssl dgst -sha${alg:2} -hmac "$key" -binary ;;
    RS256|RS384|RS512) openssl dgst -sha${alg:2} -sign "$key" ;;
    PS256|PS384|PS512) openssl dgst -sha${alg:2} -sign "$key" \
                         -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest ;;
    ES256) openssl dgst -sha256 -sign "$key" | der_ecdsa_to_raw 32 ;;
    ES384) openssl dgst -sha384 -sign "$key" | der_ecdsa_to_raw 48 ;;
    ES512) openssl dgst -sha512 -sign "$key" | der_ecdsa_to_raw 66 ;;
    *) echo "Error: unsupported signature algorithm $alg" >&2; return 1 ;;
  esac | b64url
}

# jwt_sign ALG KEY HEADER_JSON PAYLOAD_JSON : print a compact signed JWT
function jwt_sign {
  local h p
  h=$(printf '%s' "$3" | b64url)
  p=$(printf '%s' "$4" | b64url)
  echo "$h.$p.$(printf '%s.%s' "$h" "$p" | jws_sign "$1" "$2")"
}

# key_alg KEY_FILE : default JWS algorithm for a private key
function key_alg {
  local txt
  txt=$(openssl pkey -in "$1" -noout -text 2>/dev/null)
  case "$txt" in
    *prime256v1*|*P-256*) echo ES256 ;;
    *secp384r1*|*P-384*) echo ES384 ;;
    *secp521r1*|*P-521*) echo ES512 ;;
    *modulus*) echo RS256 ;;
    *) echo "Error: $1 is not a RSA or EC (P-256, P-384, P-521) private key" >&2; return 1 ;;
  esac
}

# ---------------------------------------------------------------------------
# Client authentication
# ---------------------------------------------------------------------------

# client_assertion ALG KEY AUDIENCE : JWT for client_secret_jwt / private_key_jwt (RFC 7523)
function client_assertion {
  local alg=$1 key=$2 aud=$3 now header payload
  now=$(date +%s)
  header=$(jq -cn --arg alg "$alg" --arg kid "$CLIENT_KEY_ID" \
    '{alg:$alg, typ:"JWT"} + (if $kid != "" then {kid:$kid} else {} end)')
  payload=$(jq -cn --arg id "$CLIENT_ID" --arg aud "$aud" --arg jti "$(openssl rand -hex 16)" \
    --argjson now "$now" '{iss:$id, sub:$id, aud:$aud, jti:$jti, iat:$now, exp:($now + 60)}')
  jwt_sign "$alg" "$key" "$header" "$payload"
}

# client_auth_args ENDPOINT [DEFAULT_METHOD]
# Fill the CLIENT_AUTH array with the curl arguments authenticating the client,
# according to --client-auth (default : client_secret_post).
function client_auth_args {
  local method=${CLIENT_AUTH_METHOD:-${2:-client_secret_post}} aud alg assertion
  case "$method" in
    client_secret_post)
      CLIENT_AUTH=(--data-urlencode "client_id=$CLIENT_ID" --data-urlencode "client_secret=$CLIENT_SECRET")
      ;;
    client_secret_basic)
      # RFC 6749 section 2.3.1 : id and secret are form-urlencoded before base64
      CLIENT_AUTH=(--user "$(urlencode "$CLIENT_ID"):$(urlencode "$CLIENT_SECRET")")
      ;;
    client_secret_jwt|private_key_jwt)
      if [ -z "$CLIENT_ASSERTION_AUD" ] && [ -z "$TOKEN_ENDPOINT" ] && [ -n "$OPENID_ENDPOINT" ]; then
        TOKEN_ENDPOINT=$(discover token_endpoint)
      fi
      # RFC 7523 : the token endpoint URL identifies the authorization server
      aud=${CLIENT_ASSERTION_AUD:-${TOKEN_ENDPOINT:-$1}}
      if [ "$method" == client_secret_jwt ]; then
        [ -z "$CLIENT_SECRET" ] && { echo "Error: --client-secret is missing" >&2; exit 1; }
        alg=${CLIENT_ASSERTION_ALG:-HS256}
        assertion=$(client_assertion "$alg" "$CLIENT_SECRET" "$aud") || exit 1
      else
        [ -z "$CLIENT_KEY" ] && { echo "Error: --client-key is missing" >&2; exit 1; }
        alg=${CLIENT_ASSERTION_ALG:-$(key_alg "$CLIENT_KEY")} || exit 1
        assertion=$(client_assertion "$alg" "$CLIENT_KEY" "$aud") || exit 1
      fi
      CLIENT_AUTH=(--data-urlencode "client_id=$CLIENT_ID"
        --data-urlencode "client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        --data-urlencode "client_assertion=$assertion")
      ;;
    none)
      CLIENT_AUTH=(--data-urlencode "client_id=$CLIENT_ID")
      ;;
    tls_client_auth|self_signed_tls_client_auth)
      # RFC 8705 : the client is authenticated by its TLS certificate
      [ -z "$CLIENT_CERT" ] && { echo "Error: --client-cert is missing" >&2; exit 1; }
      CLIENT_AUTH=(--data-urlencode "client_id=$CLIENT_ID")
      ;;
    *)
      echo "Error: unsupported client authentication method $method" >&2
      exit 1
      ;;
  esac
}

# ---------------------------------------------------------------------------
# DPoP (RFC 9449) helpers
# ---------------------------------------------------------------------------

# Load the DPoP private key (EC P-256), or generate it if the file is missing.
# The key must be kept between calls : tokens are bound to it.
function dpop_init_key {
  if [ ! -f "$DPOP_KEY" ]; then
    (umask 077 && openssl ecparam -genkey -name prime256v1 -noout -out "$DPOP_KEY" 2>/dev/null) || {
      echo "Error: unable to generate DPoP key in $DPOP_KEY" >&2
      exit 1
    }
    echo "-- DPoP key generated in $DPOP_KEY (reuse it with --dpop-key)" >&2
  fi
  local pub
  pub=$(openssl ec -in "$DPOP_KEY" -pubout -outform DER 2>/dev/null | tail -c 64 | xxd -p | tr -d '\n')
  if [ ${#pub} -ne 128 ]; then
    echo "Error: $DPOP_KEY is not an EC P-256 private key" >&2
    exit 1
  fi
  local x y
  x=$(echo -n ${pub:0:64} | xxd -r -p | b64url)
  y=$(echo -n ${pub:64:64} | xxd -r -p | b64url)
  # members in lexicographic order, no whitespace : required for the RFC 7638 thumbprint
  DPOP_JWK="{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"$x\",\"y\":\"$y\"}"
  DPOP_JKT=$(printf '%s' "$DPOP_JWK" | openssl dgst -sha256 -binary | b64url)
}

# dpop_proof HTM HTU [ACCESS_TOKEN]
# Print a signed DPoP proof JWT (ES256). With an access token, the "ath" claim is added.
function dpop_proof {
  local htm=$1 htu=${2%%[?#]*} token=$3
  local ath=""
  [ -n "$token" ] && ath=$(printf '%s' "$token" | openssl dgst -sha256 -binary | b64url)
  local header payload
  header=$(printf '{"typ":"dpop+jwt","alg":"ES256","jwk":%s}' "$DPOP_JWK")
  payload=$(jq -cn \
    --arg jti "$(openssl rand -hex 16)" --arg htm "$htm" --arg htu "$htu" \
    --argjson iat "$(date +%s)" --arg ath "$ath" --arg nonce "$DPOP_NONCE" \
    '{jti:$jti, htm:$htm, htu:$htu, iat:$iat}
     + (if $ath != "" then {ath:$ath} else {} end)
     + (if $nonce != "" then {nonce:$nonce} else {} end)')
  jwt_sign ES256 "$DPOP_KEY" "$header" "$payload"
}

# oidc_curl METHOD URL ACCESS_TOKEN_FOR_ATH [curl args...]
# Send a request. With --enable-dpop, add a DPoP proof and, if the server asks for
# a nonce (error "use_dpop_nonce", RFC 9449 section 8/9), retry once with it.
function oidc_curl {
  local htm=$1 htu=$2 token=$3
  shift 3
  if [[ "$DPOP" != 'true' ]]; then
    curl -sS --request "$htm" --url "$htu" "$@"
    return
  fi
  local headers body nonce
  headers=$(mktemp)
  body=$(curl -sS -D "$headers" --request "$htm" --url "$htu" \
    --header "DPoP: $(dpop_proof "$htm" "$htu" "$token")" "$@")
  nonce=$(grep -i '^dpop-nonce:' "$headers" | tail -1 | cut -d: -f2- | tr -d ' \r')
  if [ -n "$nonce" ] && { echo "$body" | grep -q use_dpop_nonce || grep -qi 'use_dpop_nonce' "$headers"; }; then
    echo "-- DPoP-Nonce required by server: $nonce" >&2
    DPOP_NONCE=$nonce
    body=$(curl -sS -D "$headers" --request "$htm" --url "$htu" \
      --header "DPoP: $(dpop_proof "$htm" "$htu" "$token")" "$@")
  fi
  rm -f "$headers"
  echo "$body"
}

# Authorization header for a protected resource : "DPoP" scheme for bound tokens
function auth_scheme {
  [[ "$DPOP" == 'true' ]] && echo DPoP || echo Bearer
}

# ---------------------------------------------------------------------------
# Operations
# ---------------------------------------------------------------------------

function get_oidc_server_infos {
    curl -sS $OPENID_ENDPOINT | jq $FIELD -r
}

function client_credentials {
    client_auth_args "$TOKEN_ENDPOINT"
    args=(--header 'Accept: */*' \
      --header 'Content-Type: application/x-www-form-urlencoded' \
      "${CLIENT_AUTH[@]}" \
      --data grant_type=client_credentials
    )
    oidc_curl POST "$TOKEN_ENDPOINT" "" "${args[@]}" "${RESOURCE_ARGS[@]}" | jq $FIELD -r
}

# token_type_urn TYPE : RFC 8693 token type identifier, from a short name
# (access_token, refresh_token, id_token, jwt, saml1, saml2) or a full URN
function token_type_urn {
  case "$1" in
    access_token|refresh_token|id_token|jwt|saml1|saml2) echo "urn:ietf:params:oauth:token-type:$1" ;;
    *) echo "$1" ;;
  esac
}

function token_exchange {
    client_auth_args "$TOKEN_ENDPOINT"
    args=(--header 'Accept: */*' \
      --header 'Content-Type: application/x-www-form-urlencoded' \
      "${CLIENT_AUTH[@]}" \
      --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
      --data-urlencode "subject_token=${SUBJECT_TOKEN:-$ACCESS_TOKEN}" \
      --data-urlencode "subject_token_type=$(token_type_urn "${SUBJECT_TOKEN_TYPE:-access_token}")"
    )
    [ -n "$REQUESTED_TOKEN_TYPE" ] && args+=(--data-urlencode "requested_token_type=$(token_type_urn "$REQUESTED_TOKEN_TYPE")")
    for aud in "${AUDIENCES[@]}"; do args+=(--data-urlencode "audience=$aud"); done
    [ -n "$SCOPE" ] && args+=(--data-urlencode "scope=$SCOPE")
    if [ -n "$ACTOR_TOKEN" ]; then
      args+=(--data-urlencode "actor_token=$ACTOR_TOKEN" \
             --data-urlencode "actor_token_type=$(token_type_urn "${ACTOR_TOKEN_TYPE:-access_token}")")
    fi
    # Keycloak extensions : external token (subject_issuer), impersonation, brokered token
    [ -n "$ISSUER" ] && args+=(--data-urlencode "subject_issuer=$ISSUER")
    [ -n "$REQUESTED_SUBJECT" ] && args+=(--data-urlencode "requested_subject=$REQUESTED_SUBJECT")
    [ -n "$REQUESTED_ISSUER" ] && args+=(--data-urlencode "requested_issuer=$REQUESTED_ISSUER")
    oidc_curl POST "$TOKEN_ENDPOINT" "" "${args[@]}" "${RESOURCE_ARGS[@]}" | jq $FIELD -r
}

function resource_owner_password_grant {
    client_auth_args "$TOKEN_ENDPOINT"
    args=(--header 'Accept: */*' \
      --header 'Content-Type: application/x-www-form-urlencoded' \
      "${CLIENT_AUTH[@]}" \
      --data username=$USERNAME \
      --data password=$PASSWORD \
      --data scope=$SCOPE \
      --data grant_type=password
    )
    oidc_curl POST "$TOKEN_ENDPOINT" "" "${args[@]}" "${RESOURCE_ARGS[@]}" | jq $FIELD -r
}

function jwt_bearer {
    client_auth_args "$TOKEN_ENDPOINT"
    args=(--header 'Accept: */*' \
      --header 'Content-Type: application/x-www-form-urlencoded' \
      "${CLIENT_AUTH[@]}" \
      --data scope=$SCOPE \
      --data-urlencode assertion=$ASSERTION \
      --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer"
    )
    oidc_curl POST "$TOKEN_ENDPOINT" "" "${args[@]}" "${RESOURCE_ARGS[@]}" | jq $FIELD -r
}

function refresh_token {
    client_auth_args "$TOKEN_ENDPOINT"
    args=(--header 'Accept: */*' \
      --header 'Content-Type: application/x-www-form-urlencoded' \
      "${CLIENT_AUTH[@]}" \
      --data refresh_token=$REFRESH_TOKEN \
      --data grant_type=refresh_token
    )
    oidc_curl POST "$TOKEN_ENDPOINT" "" "${args[@]}" "${RESOURCE_ARGS[@]}" | jq $FIELD -r
}

function token_introspect {
    # historically client_secret_basic for introspection, --client-auth overrides it
    client_auth_args "$TOKEN_INTROSPECTION_ENDPOINT" client_secret_basic
    curl -sS --request POST --url $TOKEN_INTROSPECTION_ENDPOINT \
      --header 'Accept: */*' \
      --header 'Content-Type: application/x-www-form-urlencoded' \
      "${CLIENT_AUTH[@]}" \
      --data token=$ACCESS_TOKEN \
 | jq $FIELD -r
}

function revoke {
    # RFC 7009 : a successful revocation returns an empty HTTP 200 response,
    # so we don't pipe to jq (only an error body, if any, is printed).
    client_auth_args "$REVOCATION_ENDPOINT"
    args=(--request POST --url $REVOCATION_ENDPOINT \
      --header 'Accept: */*' \
      --header 'Content-Type: application/x-www-form-urlencoded' \
      "${CLIENT_AUTH[@]}" \
      --data token=$TOKEN
    )
    [[ ! -z "$TOKEN_TYPE_HINT" ]] && args+=(--data token_type_hint="$TOKEN_TYPE_HINT")
    curl -sS "${args[@]}"
}

function user_info {
    args=(--header 'Accept: */*' \
      --header 'Content-Type: application/x-www-form-urlencoded' \
      --header "Authorization: $(auth_scheme) $ACCESS_TOKEN"
    )
    oidc_curl GET "$USERINFO_ENDPOINT" "$ACCESS_TOKEN" "${args[@]}" | jq $FIELD -r
}

function device_code_request {
  client_auth_args "$DEVICE_ENDPOINT"
  args=(--request POST --url $DEVICE_ENDPOINT \
      --header 'Accept: */*' \
      --header 'Content-Type: application/x-www-form-urlencoded' \
      "${CLIENT_AUTH[@]}"
  )
  [ -n "$SCOPE" ] && args+=(--data-urlencode "scope=$SCOPE")
  curl -sS "${args[@]}" "${RESOURCE_ARGS[@]}"
}

function device_code {
  device_code_request | jq $FIELD -r
}

function poll_token_request {
    client_auth_args "$TOKEN_ENDPOINT"
    args=(--header 'Accept: */*' \
      --header 'Content-Type: application/x-www-form-urlencoded' \
      "${CLIENT_AUTH[@]}" \
      --data-urlencode device_code=$DEVICE_CODE \
      --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:device_code"
    )
    oidc_curl POST "$TOKEN_ENDPOINT" "" "${args[@]}" "${RESOURCE_ARGS[@]}"
}

# poll_loop INTERVAL EXPIRES_IN : poll the token endpoint until the user has
# approved or denied the request, or the device code has expired (RFC 8628 section 3.4/3.5)
function poll_loop {
  local interval=${1:-5} deadline=$(( $(date +%s) + ${2:-600} )) resp error
  while true; do
    resp=$(poll_token_request)
    error=$(echo "$resp" | jq -r '.error // empty' 2>/dev/null)
    case "$error" in
      authorization_pending) ;;
      slow_down) interval=$(( interval + 5 )) ;;
      "") echo "$resp" | jq $FIELD -r; return 0 ;;
      *) echo "$resp" | jq $FIELD -r; return 1 ;;
    esac
    if (( $(date +%s) + interval > deadline )); then
      echo "Error: the device code has expired" >&2
      return 1
    fi
    echo "-- $error, next poll in ${interval}s" >&2
    sleep $interval
  done
}

function poll_token {
    if [[ "$WAIT" == 'true' ]]; then
      poll_loop "$INTERVAL"
    else
      poll_token_request | jq $FIELD -r
    fi
}

# device_flow : device authorization request, then poll until the user has logged in
function device_flow {
  local resp
  resp=$(device_code_request)
  DEVICE_CODE=$(echo "$resp" | jq -r '.device_code // empty')
  if [ -z "$DEVICE_CODE" ]; then
    echo "$resp" | jq -r .
    return 1
  fi
  echo "$resp" | jq -r '"OPEN THIS URI IN YOUR WEB BROWSER\n" + (.verification_uri_complete // .verification_uri)
    + (if .verification_uri_complete then "" else "\nAND ENTER THE CODE: " + .user_code end)' >&2
  echo "user code: $(echo "$resp" | jq -r .user_code)" >&2
  poll_loop "$(echo "$resp" | jq -r '.interval // 5')" "$(echo "$resp" | jq -r '.expires_in // 600')"
}

function implicit_grant {
  echo "OPEN THIS URI IN YOUR WEB BROWSER"
  echo "$AUTHORIZATION_ENDPOINT?client_id=$CLIENT_ID&scope=$SCOPE&response_type=token&response_mode=query&redirect_uri=$REDIRECT_URI&acr_values=$ACR"

  echo "-- LISTENING ON PORT $HTTP_PORT FOR A REDIRECT"

  # listening for a reponse
  # from : https://stackoverflow.com/questions/26455434/create-a-minimum-rest-web-server-with-netcat-nc
  rm -f /tmp/out
  mkfifo /tmp/out
  trap "rm -f /tmp/out" EXIT
  cat /tmp/out | nc -l $HTTP_PORT > >( # parse the netcat output, to build the answer redirected to the pipe "/tmp/out".
    export REQUEST=
    while read line
    do
      line=$(echo "$line" | tr -d '[\r\n]')
      if echo "$line" | grep -qE '^GET /' # if line starts with "GET /"
      then
        REQUEST=$(echo "$line" | cut -d ' ' -f2) # extract the request
      elif [ "x$line" = x ] # empty line / end of request
      then
        HTTP_200="HTTP/1.1 200 OK"
        HTTP_LOCATION="Location:"
        HTTP_404="HTTP/1.1 404 Not Found"
        # call a script here
        # Note: REQUEST is exported, so the script can parse it (to answer 200/403/404 status code + content)
        if echo $REQUEST | grep -qE '^/'
        then
          # https://riptutorial.com/bash/example/29664/request-method--get
          ACCESS_TOKEN=$(echo "$REQUEST" | sed -n 's/^.*access_token=\([^&]*\).*$/\1/p')
          HTML="<html><head><body></body><script>\
                 var paramStr = window.location.hash.substring(1);\
                 if(paramStr == \"\"){\
                    paramStr = window.location.search.substring(1);\
                 }\
                 var params = {} \
                 var vars = paramStr.split('&');
                 for (var i = 0; i < vars.length; i++) {
                   var pair = vars[i].split('=');
                   params[pair[0]] = decodeURIComponent(pair[1]);
                 }
                 document.write(JSON.stringify(params));
                 </script></html>"
          printf "%s\n%s %s\n\n%s\n" "$HTTP_200" "$HTTP_LOCATION" $REQUEST $HTML > /tmp/out
          exit 0
        fi
      fi
    done
    exit 1
  )
}

function pushed_authorization_request {
  # RFC 9126 : push the authorization request parameters to the PAR endpoint,
  # the server answers with a request_uri to be used in the authorization request.
  client_auth_args "$PAR_ENDPOINT"
  par_args=(--header 'Accept: */*' \
    --header 'Content-Type: application/x-www-form-urlencoded' \
    "${CLIENT_AUTH[@]}" \
    --data response_type=code \
    --data response_mode=query \
    --data scope=$SCOPE \
    --data redirect_uri=$REDIRECT_URI \
    --data acr_values=$ACR
  )
  [[ "$ADD_STATE" == 'true' ]] && par_args+=(--data state="$STATE")
  [[ "$ADD_NONCE" == 'true' ]] && par_args+=(--data nonce="$NONCE")
  [[ "$PKCE" == 'true' ]] && par_args+=(--data code_challenge_method=S256 --data code_challenge="$CHALLENGE")
  par_args+=("${RESOURCE_ARGS[@]}")
  # with --enable-dpop, oidc_curl adds a DPoP proof : the code will be bound to the key
  REQUEST_URI=$(oidc_curl POST "$PAR_ENDPOINT" "" "${par_args[@]}" | jq .request_uri -r)
}

function authorization_code_grant {
  if [ ! -z "$PKCE" ] ; then
    echo "-- Generating PKCE CODES"
    gen_pkce_codes
  fi

  if [ ! -z "$PAR" ] ; then
    echo "-- Sending Pushed Authorization Request"
    pushed_authorization_request
    echo "request_uri is: $REQUEST_URI"
    params="$AUTHORIZATION_ENDPOINT?client_id=$CLIENT_ID&request_uri=$REQUEST_URI"
  else
    params="$AUTHORIZATION_ENDPOINT?client_id=$CLIENT_ID&scope=$SCOPE&response_type=code&response_mode=query&redirect_uri=$REDIRECT_URI&acr_values=$ACR"
    [[ "$ADD_STATE" == 'true' ]] && params="$params&state=$STATE"
    [[ "$ADD_NONCE" == 'true' ]] && params="$params&nonce=$NONCE"
    [[ "$PKCE" == 'true' ]] && params="$params&code_challenge_method=S256&code_challenge=$CHALLENGE"
    for res in "${RESOURCES[@]}"; do params="$params&resource=$(urlencode "$res")"; done
    [ -n "$AUTHORIZATION_DETAILS" ] && params="$params&authorization_details=$(urlencode "$AUTHORIZATION_DETAILS")"
    # RFC 9449 section 10 : bind the authorization code to the DPoP key
    [[ "$DPOP" == 'true' ]] && params="$params&dpop_jkt=$DPOP_JKT"
  fi
  echo "OPEN THIS URI IN YOUR WEB BROWSER"
  echo "$params"

  echo "-- LISTENING ON PORT $HTTP_PORT FOR A REDIRECT"

  # listening for a reponse
  # from : https://stackoverflow.com/questions/26455434/create-a-minimum-rest-web-server-with-netcat-nc
  rm -f /tmp/out
  mkfifo /tmp/out
  trap "rm -f /tmp/out" EXIT
  cat /tmp/out | nc -l $HTTP_PORT > >( # parse the netcat output, to build the answer redirected to the pipe "/tmp/out".
    export REQUEST=
    while read line
    do
      line=$(echo "$line" | tr -d '[\r\n]')
      if echo "$line" | grep -qE '^GET /' # if line starts with "GET /"
      then
        REQUEST=$(echo "$line" | cut -d ' ' -f2) # extract the request
      elif [ "x$line" = x ] # empty line / end of request
      then
        HTTP_200="HTTP/1.1 200 OK"
        HTTP_LOCATION="Location:"
        HTTP_404="HTTP/1.1 404 Not Found"
        # call a script here
        # Note: REQUEST is exported, so the script can parse it (to answer 200/403/404 status code + content)
        if echo $REQUEST | grep -qE '^/'
        then
          # https://riptutorial.com/bash/example/29664/request-method--get
          ACCESS_TOKEN=$(echo "$REQUEST" | sed -n 's/^.*access_token=\([^&]*\).*$/\1/p')
          echo AUTHORIZATION_CODE=$(echo "$REQUEST" | sed -n 's/^.*code=\([^&]*\).*$/\1/p') >/tmp/code
          HTML="<html><head><body>You can close this window.</body><script>window.close();</script></html>"
          printf "%s\n%s %s\n\n%s\n" "$HTTP_200" "$HTTP_LOCATION" $REQUEST $HTML > /tmp/out
          exit 0
        fi
      fi
    done
    exit 1
  )

  . /tmp/code

  # if auth code set, then request
  if [ ! -z "$AUTHORIZATION_CODE" ] ; then 
    auth_code
  fi

}

function auth_code {
    client_auth_args "$TOKEN_ENDPOINT"
    args=(--header 'Accept: */*' \
      --header 'Content-Type: application/x-www-form-urlencoded' \
      "${CLIENT_AUTH[@]}" \
      --data-urlencode code=$AUTHORIZATION_CODE \
      --data redirect_uri=$REDIRECT_URI \
      --data grant_type=authorization_code
    )
    [[ "$ADD_STATE" == 'true' ]] && args+=(--data state="$STATE")
    [[ "$ADD_NONCE" == 'true' ]] && args+=(--data nonce="$NONCE")
    [[ "$PKCE" == 'true' ]] && args+=(--data code_verifier="$VERIFIER")
    oidc_curl POST "$TOKEN_ENDPOINT" "" "${args[@]}" "${RESOURCE_ARGS[@]}" | jq $FIELD -r
}

function end_session {
    client_auth_args "$END_SESSION_ENDPOINT"
    args=(--header 'Accept: */*' \
      --header 'Content-Type: application/x-www-form-urlencoded' \
      --header "Authorization: $(auth_scheme) $ACCESS_TOKEN" \
      "${CLIENT_AUTH[@]}" \
      --data refresh_token=$REFRESH_TOKEN
    )
    oidc_curl POST "$END_SESSION_ENDPOINT" "$ACCESS_TOKEN" "${args[@]}" | jq $FIELD -r
}

# RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0) : the user is
# logged out by opening the end session endpoint in the browser
function rp_initiated_logout {
  local url="$END_SESSION_ENDPOINT?client_id=$(urlencode "$CLIENT_ID")"
  [ -n "$ID_TOKEN" ] && url="$url&id_token_hint=$(urlencode "$ID_TOKEN")"
  [ -n "$POST_LOGOUT_REDIRECT_URI" ] && url="$url&post_logout_redirect_uri=$(urlencode "$POST_LOGOUT_REDIRECT_URI")"
  [[ "$ADD_STATE" == 'true' ]] && url="$url&state=$(urlencode "$STATE")"
  [ -n "$LOGOUT_HINT" ] && url="$url&logout_hint=$(urlencode "$LOGOUT_HINT")"
  echo "OPEN THIS URI IN YOUR WEB BROWSER"
  echo "$url"

  # local post logout redirect URI : wait for the redirect and show its parameters
  local port
  port=$(echo "$POST_LOGOUT_REDIRECT_URI" | sed -nE 's#^http://(localhost|127\.0\.0\.1):([0-9]+).*$#\2#p')
  if [ -n "$port" ]; then
    echo "-- LISTENING ON PORT $port FOR THE POST LOGOUT REDIRECT"
    local request
    request=$(printf 'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body>You are logged out, you can close this window.</body></html>' \
      | nc -l $port | head -1 | cut -d ' ' -f2)
    echo "-- redirected to $request"
    if [[ "$ADD_STATE" == 'true' ]]; then
      [ "$(echo "$request" | sed -n 's/^.*state=\([^&]*\).*$/\1/p')" == "$(urlencode "$STATE")" ] \
        && echo "-- state OK" || { echo "Error: state mismatch" >&2; return 1; }
    fi
  fi
}

# ---------------------------------------------------------------------------
# Dynamic client registration (RFC 7591) and management (RFC 7592)
# ---------------------------------------------------------------------------

# client_metadata : JSON metadata from --client-metadata (JSON or @file),
# completed with --client-name, --redirect-uri, --scope, --client-auth, --client-id
function client_metadata {
  local base='{}'
  if [ -n "$CLIENT_METADATA" ]; then
    if [ "${CLIENT_METADATA:0:1}" == "@" ]; then base=$(cat "${CLIENT_METADATA:1}"); else base=$CLIENT_METADATA; fi
  fi
  echo "$base" | jq -c --arg name "$CLIENT_NAME" --arg uri "$REDIRECT_URI" --arg scope "$SCOPE" \
    --arg auth "$CLIENT_AUTH_METHOD" --arg id "$CLIENT_ID" '.
    + (if $name != "" then {client_name:$name} else {} end)
    + (if $uri != "" then {redirect_uris:[$uri]} else {} end)
    + (if $scope != "" then {scope:$scope} else {} end)
    + (if $auth != "" then {token_endpoint_auth_method:$auth} else {} end)
    + (if $id != "" then {client_id:$id} else {} end)'
}

function register_client {
  args=(--request POST --url "$REGISTRATION_ENDPOINT" \
    --header 'Accept: application/json' \
    --header 'Content-Type: application/json' \
    --data "$(client_metadata)"
  )
  [ -n "$INITIAL_ACCESS_TOKEN" ] && args+=(--header "Authorization: Bearer $INITIAL_ACCESS_TOKEN")
  curl -sS "${args[@]}" | jq $FIELD -r
}

# client_registration METHOD : read (GET), update (PUT) or delete (DELETE) a registered client
function client_registration {
  local method=$1 resp code
  args=(--request "$method" --url "$REGISTRATION_CLIENT_URI" \
    --header 'Accept: application/json' \
    --header "Authorization: Bearer $REGISTRATION_ACCESS_TOKEN"
  )
  [ "$method" == PUT ] && args+=(--header 'Content-Type: application/json' --data "$(client_metadata)")
  if [ "$method" == DELETE ]; then
    # RFC 7592 : 204 No Content when the client is deleted
    resp=$(curl -sS -w '\n%{http_code}' "${args[@]}")
    code=$(echo "$resp" | tail -1)
    [ "$code" == 204 ] && { echo "-- client deleted" >&2; return; }
    echo "$resp" | sed '$d'
    echo "Error: HTTP $code" >&2
    return 1
  fi
  curl -sS "${args[@]}" | jq $FIELD -r
}

function dpop_proof_operation {
    dpop_proof "$HTM" "$HTU" "$ACCESS_TOKEN"
}

function b64url_decode {
  local v
  v=$(printf '%s' "$1" | tr '_-' '/+')
  while (( ${#v} % 4 )); do v="$v="; done
  printf '%s' "$v" | base64 -d
}

# der_tlv TAG HEX : DER encoding of a value (hex)
function der_tlv {
  local len=$(( ${#2} / 2 ))
  if (( len < 128 )); then printf '%s%02x%s' "$1" $len "$2"
  elif (( len < 256 )); then printf '%s81%02x%s' "$1" $len "$2"
  else printf '%s82%04x%s' "$1" $len "$2"
  fi
}

# der_uint HEX : DER INTEGER (unsigned big endian value)
function der_uint {
  local v
  v=$(printf '%s' "$1" | sed 's/^\(00\)*//')
  [ -z "$v" ] && v=00
  (( 0x${v:0:2} >= 0x80 )) && v="00$v"
  der_tlv 02 "$v"
}

# jwk_to_pem JWK_JSON : print the PEM public key of a JWK (x5c, RSA, EC, Ed25519)
function jwk_to_pem {
  local jwk=$1 x5c kty hex
  x5c=$(echo "$jwk" | jq -r '.x5c[0] // empty')
  if [ -n "$x5c" ]; then
    printf -- '-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n' "$x5c" \
      | openssl x509 -pubkey -noout
    return
  fi
  b64hex() { b64url_decode "$(echo "$jwk" | jq -r ".$1")" | xxd -p | tr -d '\n'; }
  kty=$(echo "$jwk" | jq -r .kty)
  case "$kty/$(echo "$jwk" | jq -r '.crv // empty')" in
    RSA/)
      # SubjectPublicKeyInfo { rsaEncryption, BIT STRING { RSAPublicKey { n, e } } }
      hex=$(der_tlv 30 "300d06092a864886f70d0101010500$(der_tlv 03 "00$(der_tlv 30 "$(der_uint "$(b64hex n)")$(der_uint "$(b64hex e)")")")") ;;
    EC/P-256) hex="3059301306072a8648ce3d020106082a8648ce3d03010703420004$(b64hex x)$(b64hex y)" ;;
    EC/P-384) hex="3076301006072a8648ce3d020106052b8104002203620004$(b64hex x)$(b64hex y)" ;;
    EC/P-521) hex="30819b301006072a8648ce3d020106052b810400230381860004$(b64hex x)$(b64hex y)" ;;
    OKP/Ed25519) hex="302a300506032b6570032100$(b64hex x)" ;;
    *) echo "Error: unsupported key type $kty" >&2; return 1 ;;
  esac
  echo -n "$hex" | xxd -r -p | openssl pkey -pubin -inform DER
}

function decode_token {
  local jwt=${TOKEN:-$ACCESS_TOKEN} parts
  parts=$(echo "$jwt" | tr '.' '\n' | wc -l | tr -d ' ')
  local header payload
  header=$(b64url_decode "$(echo "$jwt" | cut -d. -f1)")
  if [ "$parts" == 5 ]; then
    # JWE : only the protected header is readable
    jq -n --argjson h "$header" '{header:$h, payload:"encrypted (JWE)"}' | jq $FIELD -r
    return
  fi
  payload=$(b64url_decode "$(echo "$jwt" | cut -d. -f2)")
  jq -n --argjson h "$header" --argjson p "$payload" '{header:$h, payload:$p}' | jq $FIELD -r
}

# verify_token : check the signature with the server keys (jwks_uri), then exp, nbf and iss
function verify_token {
  local jwt=${TOKEN:-$ACCESS_TOKEN} h p sg alg kid header payload jwk tmp sig_ok=false
  IFS=. read h p sg <<<"$jwt"
  header=$(b64url_decode "$h")
  payload=$(b64url_decode "$p")
  alg=$(echo "$header" | jq -r .alg)
  kid=$(echo "$header" | jq -r '.kid // empty')
  tmp=$(mktemp -d)
  printf '%s.%s' "$h" "$p" > "$tmp/data"
  b64url_decode "$sg" > "$tmp/sig"

  if [[ "$alg" == HS* ]]; then
    [ "$(openssl dgst -sha${alg:2} -hmac "$CLIENT_SECRET" -binary < "$tmp/data" | b64url)" == "$sg" ] && sig_ok=true
  else
    jwk=$(curl -sS "$JWKS_URI" | jq -c --arg kid "$kid" --arg alg "$alg" \
      '[.keys[] | select(($kid == "" or .kid == $kid) and (.use // "sig") == "sig" and (.alg // $alg) == $alg)][0] // empty')
    if [ -z "$jwk" ]; then
      echo "Error: no key found in $JWKS_URI for kid '$kid' and alg $alg" >&2
      rm -rf "$tmp"; exit 1
    fi
    jwk_to_pem "$jwk" > "$tmp/pub.pem" || { rm -rf "$tmp"; exit 1; }
    case "$alg" in
      RS256|RS384|RS512)
        openssl dgst -sha${alg:2} -verify "$tmp/pub.pem" -signature "$tmp/sig" "$tmp/data" >/dev/null 2>&1 && sig_ok=true ;;
      PS256|PS384|PS512)
        openssl dgst -sha${alg:2} -verify "$tmp/pub.pem" -signature "$tmp/sig" \
          -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest "$tmp/data" >/dev/null 2>&1 && sig_ok=true ;;
      ES256|ES384|ES512)
        # raw r||s to DER
        local raw half
        raw=$(xxd -p < "$tmp/sig" | tr -d '\n')
        half=$(( ${#raw} / 2 ))
        der_tlv 30 "$(der_uint "${raw:0:$half}")$(der_uint "${raw:$half}")" | xxd -r -p > "$tmp/sig.der"
        openssl dgst -sha${alg:2} -verify "$tmp/pub.pem" -signature "$tmp/sig.der" "$tmp/data" >/dev/null 2>&1 && sig_ok=true ;;
      EdDSA|Ed25519)
        openssl pkeyutl -verify -pubin -inkey "$tmp/pub.pem" -rawin -in "$tmp/data" -sigfile "$tmp/sig" >/dev/null 2>&1 && sig_ok=true ;;
      *)
        echo "Error: unsupported algorithm $alg" >&2; rm -rf "$tmp"; exit 1 ;;
    esac
  fi
  rm -rf "$tmp"

  local result
  result=$(jq -n --argjson p "$payload" --argjson sig $sig_ok --arg alg "$alg" --arg kid "$kid" \
    --arg iss "$ISSUER" --argjson now "$(date +%s)" '
    {
      signature: (if $sig then "valid" else "invalid" end),
      alg: $alg,
      kid: (if $kid == "" then null else $kid end),
      issuer: (if $iss == "" then "unchecked" elif $p.iss == $iss then "valid" else "invalid (\($p.iss))" end),
      expired: (if $p.exp then $p.exp < $now else null end),
      expires_in: (if $p.exp then $p.exp - $now else null end),
      not_yet_valid: (if $p.nbf then $p.nbf > $now else false end)
    }
    | .valid = (.signature == "valid" and .expired != true and .not_yet_valid == false
                and (.issuer | startswith("invalid") | not))')
  echo "$result" | jq $FIELD -r
  [ "$(echo "$result" | jq .valid)" == true ]
}

function gen_pkce_codes() {
  echo "Generating PKCE Verifier"
  VERIFIER=$(LC_CTYPE=C && LANG=C && cat /dev/urandom | tr -dc 'a-zA-Z0-9' | fold -w 50 | head -n 1)
  echo "Verifier is: $VERIFIER"
  #Generate PKCE Challenge from Verifier and convert / + = characters"
  CHALLENGE=$(/bin/echo -n $VERIFIER | shasum -a 256 | cut -d " " -f 1 | xxd -r -p | base64 | tr / _ | tr + - | tr -d =)
  echo "Challenge is: $CHALLENGE"
  echo ""
  echo "*********************"
}


function show_help {

echo "PLEASE-OPEN.IT BASH CLIENT"
echo "SYNOPSIS"
echo ""
echo "oidc-client.sh --operation OP --openid-endpoint [--authorization-endpoint --token-introspection-endpoint --revocation-endpoint --pushed-authorization-request-endpoint --token-endpoint --end-session-endpoint --device-authorization-endpoint --userinfo-endpoint] --client-id --client-secret --username --password --scope --access-token --refresh-token --token --token-type-hint --issuer --assertion --redirect-uri --authorization-code --device-code --acr --field --enable-pkce --enable-par --enable-dpop --dpop-key --dpop-nonce --htm --htu --client-auth --client-key --client-key-id --client-assertion-alg --client-assertion-aud --client-cert --client-cert-key --cacert --jwks-uri --wait --interval --subject-token --subject-token-type --requested-token-type --audience --actor-token --actor-token-type --requested-subject --requested-issuer --id-token --post-logout-redirect-uri --logout-hint --registration-endpoint --client-metadata --client-name --initial-access-token --registration-client-uri --registration-access-token --resource --authorization-details "



echo "DESCRIPTION"
echo ""
echo "This script is a wrapper over oauth2/openid connect"

echo "OPTIONS"
echo "  --operation in : "
echo "    get_oidc_server_infos"
echo "    client_credentials"
echo "    resource_owner_password_grant"
echo "    end_session"
echo "    rp_initiated_logout"
echo "    register_client"
echo "    get_client_registration"
echo "    update_client_registration"
echo "    delete_client_registration"
echo "    refresh_token"
echo "    jwt_bearer"
echo "    token_exchange"
echo "    implicit_grant"
echo "    authorization_code_grant"
echo "    auth_code"
echo "    token_introspect"
echo "    revoke"
echo "    user_info"
echo "    device_code"
echo "    poll_token"
echo "    device_flow"
echo "    dpop_proof"
echo "    dpop_jkt"
echo "    decode_token"
echo "    verify_token"
echo ""
echo " --field : filter for JQ"
echo " --redirect-http-port : open a port and listen for a redirect"
echo " --random-redirect-http-port : open a random port and listen for a redirect"
echo " --enable-pkce: to use PKCE authorization code flow"
echo " --enable-par: to push the authorization request (RFC 9126) before authorization_code_grant"
echo " --client-auth METHOD: client authentication, client_secret_post (default), client_secret_basic,"
echo "     client_secret_jwt, private_key_jwt, tls_client_auth, self_signed_tls_client_auth or none (public client)"
echo " --client-cert FILE / --client-cert-key FILE: client certificate and key for mutual TLS (RFC 8705)"
echo " --cacert FILE: CA certificate to verify the server"
echo " --client-key FILE: RSA or EC private key for private_key_jwt"
echo " --client-key-id KID: kid header of the client assertion"
echo " --client-assertion-alg ALG: signature algorithm of the client assertion (default: HS256, or from the key)"
echo " --client-assertion-aud AUD: audience of the client assertion (default: token endpoint)"
echo " --subject-token / --subject-token-type: token to exchange and its type, for token_exchange"
echo "     (access_token (default), refresh_token, id_token, jwt, saml1, saml2 or a URN)"
echo " --requested-token-type TYPE: type of the token to get with token_exchange"
echo " --audience AUD: target audience of token_exchange, can be repeated"
echo " --actor-token / --actor-token-type: delegation, for token_exchange"
echo " --requested-subject USER: impersonation with token_exchange (Keycloak)"
echo " --requested-issuer IDP: get a token from an identity provider with token_exchange (Keycloak)"
echo " --id-token / --post-logout-redirect-uri / --logout-hint: for rp_initiated_logout"
echo " --client-metadata JSON|@FILE: client metadata for register_client / update_client_registration"
echo " --client-name NAME: client_name metadata"
echo " --initial-access-token TOKEN: to register a client, if the server requires it"
echo " --registration-client-uri / --registration-access-token: returned by register_client, to read, update or delete the client"
echo " --resource URI: resource indicator (RFC 8707) for authorization and token requests, can be repeated"
echo " --authorization-details JSON|@FILE: rich authorization request (RFC 9396), a JSON array"
echo " --wait: with poll_token, poll until the user has logged in"
echo " --interval SECONDS: polling interval for poll_token --wait (default: 5)"
echo " --jwks-uri: keys of the server for verify_token (default: jwks_uri of the discovery document)"
echo " --enable-dpop: bind tokens to a key with DPoP proofs (RFC 9449)"
echo " --dpop-key FILE: EC P-256 private key for DPoP, generated if missing (default: ./dpop-key.pem)"
echo " --dpop-nonce NONCE: server provided nonce to put in the DPoP proof"
echo " --htm / --htu: HTTP method and URL of the request, for the dpop_proof operation"

echo ""
echo "More : "
}

PARAMS=""
while (( "$#" )); do
  case "$1" in
    --help)
      show_help
      shift
      ;;
    --operation)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        OPERATION=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --openid-endpoint)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        OPENID_ENDPOINT=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --authorization-endpoint)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        AUTHORIZATION_ENDPOINT=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --token-introspection-endpoint)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        TOKEN_INTROSPECTION_ENDPOINT=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --revocation-endpoint)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        REVOCATION_ENDPOINT=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --pushed-authorization-request-endpoint)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        PAR_ENDPOINT=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --enable-par)
      PAR=true
      shift
      ;;
    --device-authorization-endpoint)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        DEVICE_ENDPOINT=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --userinfo-endpoint)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        USERINFO_ENDPOINT=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --redirect-http-port)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        HTTP_PORT=$2
        REDIRECT_URI=http://localhost:$HTTP_PORT
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --random-redirect-http-port)
      nc -l localhost 0 &

      HTTP_PORT=$(lsof -i \
      | grep $! \
      | awk '{print $9}' \
      | cut -d':' -f2;)
      REDIRECT_URI=http://localhost:$HTTP_PORT

      kill $!;
      shift
      ;;
    --enable-pkce)
      PKCE=true
      shift
      ;;
    --client-auth)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        CLIENT_AUTH_METHOD=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --client-key)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        CLIENT_KEY=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --client-key-id)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        CLIENT_KEY_ID=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --client-assertion-alg)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        CLIENT_ASSERTION_ALG=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --client-assertion-aud)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        CLIENT_ASSERTION_AUD=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --client-cert)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        CLIENT_CERT=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --client-cert-key)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        CLIENT_CERT_KEY=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --cacert)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        CACERT=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --subject-token)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        SUBJECT_TOKEN=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --subject-token-type)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        SUBJECT_TOKEN_TYPE=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --requested-token-type)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        REQUESTED_TOKEN_TYPE=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --audience)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        AUDIENCES+=("$2")
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --actor-token)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        ACTOR_TOKEN=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --actor-token-type)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        ACTOR_TOKEN_TYPE=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --requested-subject)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        REQUESTED_SUBJECT=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --requested-issuer)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        REQUESTED_ISSUER=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --id-token)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        ID_TOKEN=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --post-logout-redirect-uri)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        POST_LOGOUT_REDIRECT_URI=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --logout-hint)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        LOGOUT_HINT=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --registration-endpoint)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        REGISTRATION_ENDPOINT=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --client-metadata)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        CLIENT_METADATA=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --client-name)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        CLIENT_NAME=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --initial-access-token)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        INITIAL_ACCESS_TOKEN=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --registration-client-uri)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        REGISTRATION_CLIENT_URI=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --registration-access-token)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        REGISTRATION_ACCESS_TOKEN=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --resource)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        RESOURCES+=("$2")
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --authorization-details)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        AUTHORIZATION_DETAILS=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --wait)
      WAIT=true
      shift
      ;;
    --interval)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        INTERVAL=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --jwks-uri)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        JWKS_URI=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --enable-dpop)
      DPOP=true
      shift
      ;;
    --dpop-key)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        DPOP_KEY=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --dpop-nonce)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        DPOP_NONCE=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --htm)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        HTM=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --htu)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        HTU=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --token-endpoint)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        TOKEN_ENDPOINT=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --client-id)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        CLIENT_ID=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --client-secret)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        CLIENT_SECRET=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --username)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        USERNAME=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --password)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        PASSWORD=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --scope)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        SCOPE=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --access-token)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        ACCESS_TOKEN=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --refresh-token)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        REFRESH_TOKEN=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --end-session-endpoint)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        END_SESSION_ENDPOINT=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --issuer)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        ISSUER=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --assertion)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        ASSERTION=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --token)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        TOKEN=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --token-type-hint)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        TOKEN_TYPE_HINT=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --redirect-uri)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        REDIRECT_URI=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --authorization-code)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        AUTHORIZATION_CODE=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --device-code)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        DEVICE_CODE=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --acr)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        ACR=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --field)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        FIELD=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    --state)
      ADD_STATE=true
      STATE=foobar
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        ADD_STATE=true
        STATE="$2"
        shift 2
      else shift 1
      fi
      ;;
    --nonce)
      ADD_NONCE=true
      NONCE="$(date +%s)"
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        ADD_NONCE=true
        NONCE="$2"
        shift 2
      else shift 1
      fi
      ;;
    -*|--*=) # unsupported flags
      echo "Error: Unsupported flag $1" >&2
      exit 1
      ;;
    *) # preserve positional arguments
      PARAMS="$PARAMS $1"
      shift
      ;;
  esac
done


[ -n "$CLIENT_CERT" ] && CURL_TLS+=(--cert "$CLIENT_CERT")
[ -n "$CLIENT_CERT_KEY" ] && CURL_TLS+=(--key "$CLIENT_CERT_KEY")
[ -n "$CACERT" ] && CURL_TLS+=(--cacert "$CACERT")

# resource indicators (RFC 8707) and rich authorization requests (RFC 9396),
# added to the authorization request and to the token requests
RESOURCE_ARGS=()
for res in "${RESOURCES[@]}"; do RESOURCE_ARGS+=(--data-urlencode "resource=$res"); done
if [ -n "$AUTHORIZATION_DETAILS" ]; then
  [ "${AUTHORIZATION_DETAILS:0:1}" == "@" ] && AUTHORIZATION_DETAILS=$(cat "${AUTHORIZATION_DETAILS:1}")
  AUTHORIZATION_DETAILS=$(echo "$AUTHORIZATION_DETAILS" | jq -c 'if type == "array" then . else error("not an array") end' 2>/dev/null) || {
    echo "Error: --authorization-details must be a JSON array" >&2
    exit 1
  }
  RESOURCE_ARGS+=(--data-urlencode "authorization_details=$AUTHORIZATION_DETAILS")
fi

[[ "$DPOP" == 'true' ]] && dpop_init_key

case "$OPERATION" in
  get_oidc_server_infos)
    if [ -z "$OPENID_ENDPOINT" ]; then
      echo "Error: --openid-endpoint is missing" >&2
      exit 1
    fi
    get_oidc_server_infos
    ;;

  client_credentials)
    if [ -z "$OPENID_ENDPOINT" ] && [ -z "$TOKEN_ENDPOINT" ]; then
      echo "Error: --token-endpoint is missing, you can also use --openid-endpoint" >&2
      exit 1
    fi
    if [ -z "$CLIENT_ID" ] && [ -z "$CLIENT_SECRET" ]; then
      echo "Error: --client-id or --client-secret is missing" >&2
      exit 1
    fi
    if [ -z "$TOKEN_ENDPOINT" ]; then
      TOKEN_ENDPOINT=$(discover token_endpoint)
    fi
    client_credentials
    ;;
  resource_owner_password_grant)
    if [ -z "$OPENID_ENDPOINT" ] && [ -z "$TOKEN_ENDPOINT" ]; then
      echo "Error: --token-endpoint is missing, you can also use --openid-endpoint" >&2
      exit 1
    fi
    if [ -z "$CLIENT_ID" ] && [ -z "$CLIENT_SECRET" ]; then
      echo "Error: --client-id or --client-secret is missing" >&2
      exit 1
    fi
    if [ -z "$USERNAME" ] && [ -z "$PASSWORD" ]; then
      echo "Error: --username or --password is missing" >&2
      exit 1
    fi
    if [ -z "$TOKEN_ENDPOINT" ]; then
      TOKEN_ENDPOINT=$(discover token_endpoint)
    fi
    resource_owner_password_grant
    ;;
  register_client)
    if [ -z "$OPENID_ENDPOINT" ] && [ -z "$REGISTRATION_ENDPOINT" ]; then
      echo "Error: --registration-endpoint is missing, you can also use --openid-endpoint" >&2
      exit 1
    fi
    [ -z "$REGISTRATION_ENDPOINT" ] && REGISTRATION_ENDPOINT=$(discover registration_endpoint)
    register_client
    ;;
  get_client_registration|update_client_registration|delete_client_registration)
    if [ -z "$REGISTRATION_CLIENT_URI" ] || [ -z "$REGISTRATION_ACCESS_TOKEN" ]; then
      echo "Error: --registration-client-uri or --registration-access-token is missing" >&2
      exit 1
    fi
    case "$OPERATION" in
      get_*) client_registration GET ;;
      update_*) client_registration PUT ;;
      delete_*) client_registration DELETE ;;
    esac
    ;;
  rp_initiated_logout)
    if [ -z "$OPENID_ENDPOINT" ] && [ -z "$END_SESSION_ENDPOINT" ]; then
      echo "Error: --end-session-endpoint is missing, you can also use --openid-endpoint" >&2
      exit 1
    fi
    if [ -n "$POST_LOGOUT_REDIRECT_URI" ] && [ -z "$ID_TOKEN" ] && [ -z "$CLIENT_ID" ]; then
      echo "Error: --post-logout-redirect-uri needs --id-token or --client-id" >&2
      exit 1
    fi
    if [ -z "$END_SESSION_ENDPOINT" ]; then
      END_SESSION_ENDPOINT=$(discover end_session_endpoint)
    fi
    rp_initiated_logout
    ;;
  end_session)
    if [ -z "$OPENID_ENDPOINT" ] && [ -z "$END_SESSION_ENDPOINT" ]; then
      echo "Error: --end-session-endpoint is missing, you can also use --openid-endpoint" >&2
      exit 1
    fi
    if [ -z "$CLIENT_ID" ] && [ -z "$CLIENT_SECRET" ]; then
      echo "Error: --client-id or --client-secret is missing" >&2
      exit 1
    fi
    if [ -z "$ACCESS_TOKEN" ]; then
      echo "Error: --access-token is missing" >&2
      exit 1
    fi
    if [ -z "$REFRESH_TOKEN" ]; then
      echo "Error: --refresh-token is missing" >&2
      exit 1
    fi
    if [ -z "$END_SESSION_ENDPOINT" ]; then
      END_SESSION_ENDPOINT=$(discover end_session_endpoint)
    fi
    end_session
    ;;
  refresh_token)
    if [ -z "$OPENID_ENDPOINT" ] && [ -z "$TOKEN_ENDPOINT" ]; then
      echo "Error: --token-endpoint is missing, you can also use --openid-endpoint" >&2
      exit 1
    fi
    if [ -z "$CLIENT_ID" ] && [ -z "$CLIENT_SECRET" ]; then
      echo "Error: --client-id or --client-secret is missing" >&2
      exit 1
    fi
    if [ -z "$REFRESH_TOKEN" ]; then
      echo "Error: --refresh-token is missing" >&2
      exit 1
    fi
    if [ -z "$TOKEN_ENDPOINT" ]; then
      TOKEN_ENDPOINT=$(discover token_endpoint)
    fi
    refresh_token
    ;;
  jwt_bearer)
    if [ -z "$OPENID_ENDPOINT" ] && [ -z "$TOKEN_ENDPOINT" ]; then
      echo "Error: --token-endpoint is missing, you can also use --openid-endpoint" >&2
      exit 1
    fi
    if [ -z "$CLIENT_ID" ]; then
      echo "Error: --client-id is missing" >&2
      exit 1
    fi
    if [ -z "$ASSERTION" ]; then
      echo "Error: --assertion is missing" >&2
      exit 1
    fi
    if [ -z "$TOKEN_ENDPOINT" ]; then
      TOKEN_ENDPOINT=$(discover token_endpoint)
    fi
    jwt_bearer
    ;;
  token_exchange)
    if [ -z "$OPENID_ENDPOINT" ] && [ -z "$TOKEN_ENDPOINT" ]; then
      echo "Error: --token-endpoint is missing, you can also use --openid-endpoint" >&2
      exit 1
    fi
    if [ -z "$CLIENT_ID" ] && [ -z "$CLIENT_SECRET" ]; then
      echo "Error: --client-id or --client-secret is missing" >&2
      exit 1
    fi
    if [ -z "$SUBJECT_TOKEN" ] && [ -z "$ACCESS_TOKEN" ]; then
      echo "Error: --subject-token (or --access-token) is missing" >&2
      exit 1
    fi
    if [ -z "$TOKEN_ENDPOINT" ]; then
      TOKEN_ENDPOINT=$(discover token_endpoint)
    fi
    token_exchange
    ;;
  implicit_grant)
    if [ -z "$OPENID_ENDPOINT" ] && [ -z "$AUTHORIZATION_ENDPOINT" ]; then
      echo "Error: --authorization-endpoint is missing, you can also use --openid-endpoint" >&2
      exit 1
    fi
    if [ -z "$CLIENT_ID" ]; then
      echo "Error: --client-id is missing" >&2
      exit 1
    fi
    if [ -z "$REDIRECT_URI" ]; then
      echo "Error: --redirect-uri is missing" >&2
      exit 1
    fi
    if [ -z "$AUTHORIZATION_ENDPOINT" ]; then
      AUTHORIZATION_ENDPOINT=$(discover authorization_endpoint)
    fi
    implicit_grant
    ;;
  authorization_code_grant)
    if [ -z "$OPENID_ENDPOINT" ] && [ -z "$AUTHORIZATION_ENDPOINT" ]; then
      echo "Error: --authorization-endpoint is missing, you can also use --openid-endpoint" >&2
      exit 1
    fi
    if [ -z "$CLIENT_ID" ]; then
      echo "Error: --client-id is missing" >&2
      exit 1
    fi
    if [ -z "$REDIRECT_URI" ]; then
      echo "Error: --redirect-uri is missing" >&2
      exit 1
    fi
    if [ -z "$AUTHORIZATION_ENDPOINT" ]; then
      AUTHORIZATION_ENDPOINT=$(discover authorization_endpoint)
    fi
    if [ -z "$TOKEN_ENDPOINT" ]; then
      TOKEN_ENDPOINT=$(discover token_endpoint)
    fi
    if [ ! -z "$PAR" ] && [ -z "$PAR_ENDPOINT" ]; then
      PAR_ENDPOINT=$(discover pushed_authorization_request_endpoint)
    fi
    authorization_code_grant
    ;;
  auth_code)
    if [ -z "$OPENID_ENDPOINT" ] && [ -z "$TOKEN_ENDPOINT" ]; then
      echo "Error: --token-endpoint is missing, you can also use --openid-endpoint" >&2
      exit 1
    fi
    if [ -z "$CLIENT_ID" ]; then
      echo "Error: --client-id is missing" >&2
      exit 1
    fi
    if [ -z "$REDIRECT_URI" ]; then
      echo "Error: --redirect-uri is missing" >&2
      exit 1
    fi
    if [ -z "$AUTHORIZATION_CODE" ]; then
      echo "Error: --authorization-code is missing" >&2
      exit 1
    fi
    if [ -z "$TOKEN_ENDPOINT" ]; then
      TOKEN_ENDPOINT=$(discover token_endpoint)
    fi
    auth_code
    ;;
  token_introspect)
    if [ -z "$OPENID_ENDPOINT" ] && [ -z "$TOKEN_INTROSPECTION_ENDPOINT" ]; then
      echo "Error: --token-introspection-endpoint is missing, you can also use --openid-endpoint" >&2
      exit 1
    fi
    if [ -z "$CLIENT_ID" ] && [ -z "$CLIENT_SECRET" ]; then
      echo "Error: --client-id or --client-secret is missing" >&2
      exit 1
    fi
    if [ -z "$ACCESS_TOKEN" ]; then
      echo "Error: --access-token is missing" >&2
      exit 1
    fi
    if [ -z "$TOKEN_INTROSPECTION_ENDPOINT" ]; then
      TOKEN_INTROSPECTION_ENDPOINT=$(discover introspection_endpoint)
    fi
    token_introspect
    ;;
  revoke)
    if [ -z "$OPENID_ENDPOINT" ] && [ -z "$REVOCATION_ENDPOINT" ]; then
      echo "Error: --revocation-endpoint is missing, you can also use --openid-endpoint" >&2
      exit 1
    fi
    if [ -z "$CLIENT_ID" ] && [ -z "$CLIENT_SECRET" ]; then
      echo "Error: --client-id or --client-secret is missing" >&2
      exit 1
    fi
    if [ -z "$TOKEN" ]; then
      echo "Error: --token is missing" >&2
      exit 1
    fi
    if [ -z "$REVOCATION_ENDPOINT" ]; then
      REVOCATION_ENDPOINT=$(discover revocation_endpoint)
    fi
    revoke
    ;;

  user_info)
    if [ -z "$OPENID_ENDPOINT" ] && [ -z "$USERINFO_ENDPOINT" ]; then
      echo "Error: --userinfo-endpoint is missing, you can also use --openid-endpoint" >&2
      exit 1
    fi
    if [ -z "$ACCESS_TOKEN" ]; then
      echo "Error: --access-token is missing" >&2
      exit 1
    fi
    if [ -z "$USERINFO_ENDPOINT" ]; then
      USERINFO_ENDPOINT=$(discover userinfo_endpoint)
    fi
    user_info
    ;;
  device_code)
    if [ -z "$OPENID_ENDPOINT" ] && [ -z "$DEVICE_ENDPOINT" ]; then
      echo "Error: --device-endpoint is missing, you can also use --openid-endpoint" >&2
      exit 1
    fi
    if [ -z "$CLIENT_ID" ]; then
      echo "Error: --client-id is missing" >&2
      exit 1
    fi
    if [ -z "$CLIENT_SECRET" ] && [[ "${CLIENT_AUTH_METHOD:-client_secret_post}" == client_secret_* ]]; then
      echo "Error: --client-secret is missing (or use --client-auth none for a public client)" >&2
      exit 1
    fi
    if [ -z "$DEVICE_ENDPOINT" ]; then
      DEVICE_ENDPOINT=$(discover device_authorization_endpoint)
    fi
    device_code
    ;;
  poll_token)
    if [ -z "$OPENID_ENDPOINT" ] && [ -z "$TOKEN_ENDPOINT" ]; then
      echo "Error: --token-endpoint is missing, you can also use --openid-endpoint" >&2
      exit 1
    fi
    if [ -z "$CLIENT_ID" ]; then
      echo "Error: --client-id is missing" >&2
      exit 1
    fi
    if [ -z "$CLIENT_SECRET" ] && [[ "${CLIENT_AUTH_METHOD:-client_secret_post}" == client_secret_* ]]; then
      echo "Error: --client-secret is missing (or use --client-auth none for a public client)" >&2
      exit 1
    fi
    if [ -z "$DEVICE_CODE" ]; then
      echo "Error: --device-code is missing" >&2
      exit 1
    fi
    if [ -z "$TOKEN_ENDPOINT" ]; then
      TOKEN_ENDPOINT=$(discover token_endpoint)
    fi
    poll_token
    ;;
  device_flow)
    if [ -z "$OPENID_ENDPOINT" ] && { [ -z "$DEVICE_ENDPOINT" ] || [ -z "$TOKEN_ENDPOINT" ]; }; then
      echo "Error: --device-authorization-endpoint and --token-endpoint are missing, you can also use --openid-endpoint" >&2
      exit 1
    fi
    if [ -z "$CLIENT_ID" ]; then
      echo "Error: --client-id is missing" >&2
      exit 1
    fi
    [ -z "$DEVICE_ENDPOINT" ] && DEVICE_ENDPOINT=$(discover device_authorization_endpoint)
    [ -z "$TOKEN_ENDPOINT" ] && TOKEN_ENDPOINT=$(discover token_endpoint)
    device_flow
    ;;
  dpop_proof)
    if [ -z "$HTU" ]; then
      echo "Error: --htu is missing" >&2
      exit 1
    fi
    HTM=${HTM:-GET}
    dpop_init_key
    dpop_proof_operation
    ;;
  dpop_jkt)
    dpop_init_key
    echo "$DPOP_JKT"
    ;;
  decode_token)
    if [ -z "$TOKEN" ] && [ -z "$ACCESS_TOKEN" ]; then
      echo "Error: --token is missing" >&2
      exit 1
    fi
    decode_token
    ;;
  verify_token)
    if [ -z "$TOKEN" ] && [ -z "$ACCESS_TOKEN" ]; then
      echo "Error: --token is missing" >&2
      exit 1
    fi
    if [ -n "$OPENID_ENDPOINT" ]; then
      [ -z "$JWKS_URI" ] && JWKS_URI=$(discover jwks_uri)
      [ -z "$ISSUER" ] && ISSUER=$(discover issuer)
    fi
    if [ -z "$JWKS_URI" ] && [ -z "$CLIENT_SECRET" ]; then
      echo "Error: --jwks-uri is missing, you can also use --openid-endpoint (or --client-secret for HS256)" >&2
      exit 1
    fi
    verify_token
    ;;
    *)
    echo "unsupported operation"
    exit 1
    ;;
  
esac
