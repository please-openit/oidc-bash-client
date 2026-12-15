#!/bin/bash

HTTP_PORT=8080
DPOP_KEY=./dpop-key.pem

# ---------------------------------------------------------------------------
# DPoP (RFC 9449) helpers
# ---------------------------------------------------------------------------

function b64url {
  base64 | tr -d '=\n' | tr '/+' '_-'
}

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
  local header payload sig
  header=$(printf '{"typ":"dpop+jwt","alg":"ES256","jwk":%s}' "$DPOP_JWK" | b64url)
  payload=$(jq -cn \
    --arg jti "$(openssl rand -hex 16)" --arg htm "$htm" --arg htu "$htu" \
    --argjson iat "$(date +%s)" --arg ath "$ath" --arg nonce "$DPOP_NONCE" \
    '{jti:$jti, htm:$htm, htu:$htu, iat:$iat}
     + (if $ath != "" then {ath:$ath} else {} end)
     + (if $nonce != "" then {nonce:$nonce} else {} end)' | tr -d '\n' | b64url)
  # openssl produces a DER signature, JWS needs raw r||s (2 x 32 bytes)
  sig=$(printf '%s.%s' "$header" "$payload" | openssl dgst -sha256 -sign "$DPOP_KEY" \
    | openssl asn1parse -inform DER 2>/dev/null \
    | awk -F: '/INTEGER/{print $NF}' \
    | while read i; do printf '%064s' "$i" | tr ' ' 0 | tail -c 64; done \
    | xxd -r -p | b64url)
  echo "$header.$payload.$sig"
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
    args=(--header 'Accept: */*' \
      --header 'Content-Type: application/x-www-form-urlencoded' \
      --data client_id=$CLIENT_ID \
      --data client_secret=$CLIENT_SECRET \
      --data grant_type=client_credentials
    )
    oidc_curl POST "$TOKEN_ENDPOINT" "" "${args[@]}" | jq $FIELD -r
}

function token_exchange {
    args=(--header 'Accept: */*' \
      --header 'Content-Type: application/x-www-form-urlencoded' \
      --data client_id=$CLIENT_ID \
      --data client_secret=$CLIENT_SECRET \
      --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
      --data-urlencode "subject_token_type=urn:ietf:params:oauth:token-type:access_token" \
      --data subject_token=$ACCESS_TOKEN \
      --data subject_issuer=$ISSUER
    )
    oidc_curl POST "$TOKEN_ENDPOINT" "" "${args[@]}" | jq $FIELD -r
}

function resource_owner_password_grant {
    args=(--header 'Accept: */*' \
      --header 'Content-Type: application/x-www-form-urlencoded' \
      --data client_id=$CLIENT_ID \
      --data client_secret=$CLIENT_SECRET \
      --data username=$USERNAME \
      --data password=$PASSWORD \
      --data scope=$SCOPE \
      --data grant_type=password
    )
    oidc_curl POST "$TOKEN_ENDPOINT" "" "${args[@]}" | jq $FIELD -r
}

function jwt_bearer {
    args=(--header 'Accept: */*' \
      --header 'Content-Type: application/x-www-form-urlencoded' \
      --data client_id=$CLIENT_ID \
      --data client_secret=$CLIENT_SECRET \
      --data scope=$SCOPE \
      --data-urlencode assertion=$ASSERTION \
      --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer"
    )
    oidc_curl POST "$TOKEN_ENDPOINT" "" "${args[@]}" | jq $FIELD -r
}

function refresh_token {
    args=(--header 'Accept: */*' \
      --header 'Content-Type: application/x-www-form-urlencoded' \
      --data client_id=$CLIENT_ID \
      --data client_secret=$CLIENT_SECRET \
      --data refresh_token=$REFRESH_TOKEN \
      --data grant_type=refresh_token
    )
    oidc_curl POST "$TOKEN_ENDPOINT" "" "${args[@]}" | jq $FIELD -r
}

function token_introspect {
    curl -sS --request POST --url $TOKEN_INTROSPECTION_ENDPOINT \
      --header 'Accept: */*' \
      --header 'Content-Type: application/x-www-form-urlencoded' \
      --user $CLIENT_ID:$CLIENT_SECRET \
      --data token=$ACCESS_TOKEN \
 | jq $FIELD -r
}

function revoke {
    # RFC 7009 : a successful revocation returns an empty HTTP 200 response,
    # so we don't pipe to jq (only an error body, if any, is printed).
    args=(--request POST --url $REVOCATION_ENDPOINT \
      --header 'Accept: */*' \
      --header 'Content-Type: application/x-www-form-urlencoded' \
      --data client_id=$CLIENT_ID \
      --data client_secret=$CLIENT_SECRET \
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

function device_code {
  curl -sS --request POST --url $DEVICE_ENDPOINT \
      --header 'Accept: */*' \
      --header 'Content-Type: application/x-www-form-urlencoded' \
      --data client_id=$CLIENT_ID \
      --data client_secret=$CLIENT_SECRET \
  | jq $FIELD -r
}

function poll_token {
    args=(--header 'Accept: */*' \
      --header 'Content-Type: application/x-www-form-urlencoded' \
      --data client_id=$CLIENT_ID \
      --data client_secret=$CLIENT_SECRET \
      --data-urlencode device_code=$DEVICE_CODE \
      --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:device_code"
    )
    oidc_curl POST "$TOKEN_ENDPOINT" "" "${args[@]}" | jq $FIELD -r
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
  par_args=(--header 'Accept: */*' \
    --header 'Content-Type: application/x-www-form-urlencoded' \
    --data client_id=$CLIENT_ID \
    --data client_secret=$CLIENT_SECRET \
    --data response_type=code \
    --data response_mode=query \
    --data scope=$SCOPE \
    --data redirect_uri=$REDIRECT_URI \
    --data acr_values=$ACR
  )
  [[ "$ADD_STATE" == 'true' ]] && par_args+=(--data state="$STATE")
  [[ "$ADD_NONCE" == 'true' ]] && par_args+=(--data nonce="$NONCE")
  [[ "$PKCE" == 'true' ]] && par_args+=(--data code_challenge_method=S256 --data code_challenge="$CHALLENGE")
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
    args=(--header 'Accept: */*' \
      --header 'Content-Type: application/x-www-form-urlencoded' \
      --data client_id=$CLIENT_ID \
      --data client_secret=$CLIENT_SECRET \
      --data-urlencode code=$AUTHORIZATION_CODE \
      --data redirect_uri=$REDIRECT_URI \
      --data grant_type=authorization_code
    )
    [[ "$ADD_STATE" == 'true' ]] && args+=(--data state="$STATE")
    [[ "$ADD_NONCE" == 'true' ]] && args+=(--data nonce="$NONCE")
    [[ "$PKCE" == 'true' ]] && args+=(--data code_verifier="$VERIFIER")
    oidc_curl POST "$TOKEN_ENDPOINT" "" "${args[@]}" | jq $FIELD -r
}

function end_session {
    args=(--header 'Accept: */*' \
      --header 'Content-Type: application/x-www-form-urlencoded' \
      --header "Authorization: $(auth_scheme) $ACCESS_TOKEN" \
      --data client_id=$CLIENT_ID \
      --data client_secret=$CLIENT_SECRET \
      --data refresh_token=$REFRESH_TOKEN
    )
    oidc_curl POST "$END_SESSION_ENDPOINT" "$ACCESS_TOKEN" "${args[@]}" | jq $FIELD -r
}

function dpop_proof_operation {
    dpop_proof "$HTM" "$HTU" "$ACCESS_TOKEN"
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
echo "oidc-client.sh --operation OP --openid-endpoint [--authorization-endpoint --token-introspection-endpoint --revocation-endpoint --pushed-authorization-request-endpoint --token-endpoint --end-session-endpoint --device-authorization-endpoint --userinfo-endpoint] --client-id --client-secret --username --password --scope --access-token --refresh-token --token --token-type-hint --issuer --assertion --redirect-uri --authorization-code --device-code --acr --field --enable-pkce --enable-par --enable-dpop --dpop-key --dpop-nonce --htm --htu "



echo "DESCRIPTION"
echo ""
echo "This script is a wrapper over oauth2/openid connect"

echo "OPTIONS"
echo "  --operation in : "
echo "    get_oidc_server_infos"
echo "    client_credentials"
echo "    resource_owner_password_grant"
echo "    end_session"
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
echo "    dpop_proof"
echo "    dpop_jkt"
echo ""
echo " --field : filter for JQ"
echo " --redirect-http-port : open a port and listen for a redirect"
echo " --random-redirect-http-port : open a random port and listen for a redirect"
echo " --enable-pkce: to use PKCE authorization code flow"
echo " --enable-par: to push the authorization request (RFC 9126) before authorization_code_grant"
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
      fi
      ;;
    --authorization-endpoint)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        AUTHORIZATION_ENDPOINT=$2
        shift 2
      fi
      ;;
    --token-introspection-endpoint)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        TOKEN_INTROSPECTION_ENDPOINT=$2
        shift 2
      fi
      ;;
    --revocation-endpoint)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        REVOCATION_ENDPOINT=$2
        shift 2
      fi
      ;;
    --pushed-authorization-request-endpoint)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        PAR_ENDPOINT=$2
        shift 2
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
      fi
      ;;
    --userinfo-endpoint)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        USERINFO_ENDPOINT=$2
        shift 2
      fi
      ;;
    --redirect-http-port)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        HTTP_PORT=$2
        REDIRECT_URI=http://localhost:$HTTP_PORT
        shift 2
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
    --enable-dpop)
      DPOP=true
      shift
      ;;
    --dpop-key)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        DPOP_KEY=$2
        shift 2
      fi
      ;;
    --dpop-nonce)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        DPOP_NONCE=$2
        shift 2
      fi
      ;;
    --htm)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        HTM=$2
        shift 2
      fi
      ;;
    --htu)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        HTU=$2
        shift 2
      fi
      ;;
    --token-endpoint)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        TOKEN_ENDPOINT=$2
        shift 2
      fi
      ;;
    --client-id)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        CLIENT_ID=$2
        shift 2
      fi
      ;;
    --client-secret)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        CLIENT_SECRET=$2
        shift 2
      fi
      ;;
    --username)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        USERNAME=$2
        shift 2
      fi
      ;;
    --password)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        PASSWORD=$2
        shift 2
      fi
      ;;
    --scope)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        SCOPE=$2
        shift 2
      fi
      ;;
    --access-token)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        ACCESS_TOKEN=$2
        shift 2
      fi
      ;;
    --refresh-token)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        REFRESH_TOKEN=$2
        shift 2
      fi
      ;;
    --end-session-endpoint)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        END_SESSION_ENDPOINT=$2
        shift 2
      fi
      ;;
    --issuer)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        ISSUER=$2
        shift 2
      fi
      ;;
    --assertion)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        ASSERTION=$2
        shift 2
      fi
      ;;
    --token)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        TOKEN=$2
        shift 2
      fi
      ;;
    --token-type-hint)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        TOKEN_TYPE_HINT=$2
        shift 2
      fi
      ;;
    --redirect-uri)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        REDIRECT_URI=$2
        shift 2
      fi
      ;;
    --authorization-code)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        AUTHORIZATION_CODE=$2
        shift 2
      fi
      ;;
    --device-code)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        DEVICE_CODE=$2
        shift 2
      fi
      ;;
    --acr)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        ACR=$2
        shift 2
      fi
      ;;
    --field)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        FIELD=$2
        shift 2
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
      TOKEN_ENDPOINT=$(curl -sS $OPENID_ENDPOINT | jq .token_endpoint -r)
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
      TOKEN_ENDPOINT=$(curl -sS $OPENID_ENDPOINT | jq .token_endpoint -r)
    fi
    resource_owner_password_grant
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
      END_SESSION_ENDPOINT=$(curl -sS $OPENID_ENDPOINT | jq .end_session_endpoint -r)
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
      TOKEN_ENDPOINT=$(curl -sS $OPENID_ENDPOINT | jq .token_endpoint -r)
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
      TOKEN_ENDPOINT=$(curl -sS $OPENID_ENDPOINT | jq .token_endpoint -r)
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
    if [ -z "$ACCESS_TOKEN" ]; then
      echo "Error: --access-token is missing" >&2
      exit 1
    fi
    if [ -z "$ISSUER" ]; then
      echo "Error: --issuer is missing" >&2
      exit 1
    fi
    if [ -z "$TOKEN_ENDPOINT" ]; then
      TOKEN_ENDPOINT=$(curl -sS $OPENID_ENDPOINT | jq .token_endpoint -r)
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
      AUTHORIZATION_ENDPOINT=$(curl -sS $OPENID_ENDPOINT | jq .authorization_endpoint -r)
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
      AUTHORIZATION_ENDPOINT=$(curl -sS $OPENID_ENDPOINT | jq .authorization_endpoint -r)
    fi
    if [ -z "$TOKEN_ENDPOINT" ]; then
      TOKEN_ENDPOINT=$(curl -sS $OPENID_ENDPOINT | jq .token_endpoint -r)
    fi
    if [ ! -z "$PAR" ] && [ -z "$PAR_ENDPOINT" ]; then
      PAR_ENDPOINT=$(curl -sS $OPENID_ENDPOINT | jq .pushed_authorization_request_endpoint -r)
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
      TOKEN_ENDPOINT=$(curl -sS $OPENID_ENDPOINT | jq .token_endpoint -r)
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
      TOKEN_INTROSPECTION_ENDPOINT=$(curl -sS $OPENID_ENDPOINT | jq .introspection_endpoint -r)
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
      REVOCATION_ENDPOINT=$(curl -sS $OPENID_ENDPOINT | jq .revocation_endpoint -r)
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
      USERINFO_ENDPOINT=$(curl -sS $OPENID_ENDPOINT | jq .userinfo_endpoint -r)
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
    if [ -z "$CLIENT_SECRET" ]; then
      echo "Error: --client-secret is missing" >&2
      exit 1
    fi
    if [ -z "$DEVICE_ENDPOINT" ]; then
      DEVICE_ENDPOINT=$(curl -sS $OPENID_ENDPOINT | jq .device_authorization_endpoint -r)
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
    if [ -z "$CLIENT_SECRET" ]; then
      echo "Error: --client-secret is missing" >&2
      exit 1
    fi
    if [ -z "$DEVICE_CODE" ]; then
      echo "Error: --device-code is missing" >&2
      exit 1
    fi
    if [ -z "$TOKEN_ENDPOINT" ]; then
      TOKEN_ENDPOINT=$(curl -sS $OPENID_ENDPOINT | jq .token_endpoint -r)
    fi
    poll_token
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
    *)
    echo "unsupported operation"
    exit 1
    ;;
  
esac
