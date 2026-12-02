# Entra External MFA Demo Provider: Deployment Guide

This guide deploys a small OpenID Connect provider on Azure App Service that Microsoft Entra ID can use as an external MFA method. During sign-in, the user is redirected to a branded Approve / Deny page; approving satisfies the MFA requirement of a Conditional Access policy. The signing key is stored in the web app's own settings. This design is intended for demonstrations only to showcase how external MFA works. It provides no security - just a claim that Entra honors.

All commands run in Azure Cloud Shell (Bash). The Azure resources can live in any subscription you control, while the Entra configuration (app registration, external method and Conditional Access) must be done in a demo tenant where you are global admin.

Reference: Microsoft Learn, "Use Microsoft Entra MFA with an external MFA provider" ([learn.microsoft.com](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-external-method-provider)).

## Contents

- [Step 0: Set and save your variables](#step-0-set-and-save-your-variables)
- [Step 1: Create the code files](#step-1-create-the-code-files)
- [Step 2: Create the web app](#step-2-create-the-web-app)
- [Step 3: Register the app in your demo tenant](#step-3-register-the-app-in-your-demo-tenant)
- [Step 4: Create the signing certificate and apply all settings](#step-4-create-the-signing-certificate-and-apply-all-settings)
- [Step 5: Deploy the code](#step-5-deploy-the-code)
- [Step 6: Check that it is running](#step-6-check-that-it-is-running)
- [Step 7: Add the external method in Entra (demo tenant)](#step-7-add-the-external-method-in-entra-demo-tenant)
- [Step 8: Create the Conditional Access policy](#step-8-create-the-conditional-access-policy)
- [Step 9: Test the demo](#step-9-test-the-demo)
- [About the AMR claims returned](#about-the-amr-claims-returned)
- [Design notes and limits](#design-notes-and-limits)
- [Cleanup after the demo](#cleanup-after-the-demo)

## Step 0: Set and save your variables

Start your Cloud Shell at [https://shell.azure.com](https://shell.azure.com). Saving these variables to a file lets you reload them if Cloud Shell times out.

```bash
cd ~
cat > ~/eam.env <<EOF
RG=rg-eam-demo
LOC=eastus
APP=eam-demo-$RANDOM
EOF
source ~/eam.env && echo "Web app name: $APP"
```

If Cloud Shell restarts at any point, run `source ~/eam.env` before continuing.

## Step 1: Create the code files

Create requirements.txt:

```bash
cat > ~/requirements.txt <<'EOF'
flask
gunicorn
pyjwt[crypto]
cryptography
requests
EOF
```

Create app.py:

```bash
cat > ~/app.py <<'EOF'
import os, json, time, base64, html, secrets
import jwt
from jwt import PyJWKClient
from flask import Flask, request, jsonify, abort
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

app = Flask(__name__)


def load_pem(name):
    """Accepts a raw PEM or a single-line base64-encoded PEM from an app setting."""
    v = os.environ[name].strip()
    return v.encode() if v.startswith("-----BEGIN") else base64.b64decode(v)


ISSUER    = os.environ["ISSUER"].rstrip("/")   # https://<app>.azurewebsites.net
APP_ID    = os.environ["APP_ID"]               # app registration (client) ID
TENANT_ID = os.environ.get("TENANT_ID")        # optional: lock to your demo tenant
REDIRECT  = "https://login.microsoftonline.com/common/federation/externalauthprovider"

private_key = serialization.load_pem_private_key(load_pem("SIGNING_KEY_PEM"), password=None)
cert = x509.load_pem_x509_certificate(load_pem("SIGNING_CERT_PEM"))
entra_keys = PyJWKClient("https://login.microsoftonline.com/common/discovery/v2.0/keys")


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def int_b64u(i):
    return b64u(i.to_bytes((i.bit_length() + 7) // 8, "big"))


nums = cert.public_key().public_numbers()
KID = b64u(cert.fingerprint(hashes.SHA1()))
JWKS = {"keys": [{
    "kty": "RSA", "use": "sig", "alg": "RS256", "kid": KID, "x5t": KID,
    "n": int_b64u(nums.n), "e": int_b64u(nums.e),
    "x5c": [base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()],
}]}

PENDING = {}  # demo only: in-memory, single instance


@app.get("/")
def home():
    return "EAM demo provider is running."


@app.get("/.well-known/openid-configuration")
def discovery():
    return jsonify({
        "issuer": ISSUER,
        "authorization_endpoint": f"{ISSUER}/authorize",
        "jwks_uri": f"{ISSUER}/.well-known/jwks",
        "scopes_supported": ["openid"],
        "response_types_supported": ["id_token"],
        "response_modes_supported": ["form_post"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "claim_types_supported": ["normal"],
        "grant_types_supported": ["implicit"],
    })


@app.get("/.well-known/jwks")
def jwks():
    return jsonify(JWKS)


@app.post("/authorize")
def authorize():
    f = request.form
    if f.get("redirect_uri") != REDIRECT:
        abort(400, "unexpected redirect_uri")
    hint = f["id_token_hint"]
    key = entra_keys.get_signing_key_from_jwt(hint).key
    # The hint is issued already expired by design -> skip time checks, validate everything else
    c = jwt.decode(hint, key, algorithms=["RS256"], audience=APP_ID,
                   options={"verify_exp": False, "verify_nbf": False, "verify_iat": False})
    if c["iss"] != f"https://login.microsoftonline.com/{c['tid']}/v2.0":
        abort(400, "bad issuer")
    if TENANT_ID and c["tid"] != TENANT_ID:
        abort(403, "tenant not allowed")
    acr_values = (json.loads(f.get("claims") or "{}")
                  .get("id_token", {}).get("acr", {}).get("values", ["possessionorinherence"]))
    tx = secrets.token_urlsafe(24)
    PENDING[tx] = {"sub": c["sub"], "aud": f["client_id"], "nonce": f.get("nonce"),
                   "state": f.get("state"), "acr": acr_values, "exp": time.time() + 240}
    user = html.escape(c.get("preferred_username") or c.get("name") or "user")
    return f"""<html><body style="font-family:Segoe UI;text-align:center;margin-top:10%">
      <h2>Contoso Demo MFA</h2><p>Approve sign-in for <b>{user}</b>?</p>
      <form method="post" action="/complete"><input type="hidden" name="tx" value="{tx}">
        <button name="decision" value="approve">Approve</button>
        <button name="decision" value="deny">Deny</button></form></body></html>"""


def post_back(fields):
    inputs = "".join(f'<input type="hidden" name="{k}" value="{html.escape(v)}">'
                     for k, v in fields.items() if v)
    return f"""<html><body onload="document.forms[0].submit()">
      <form method="post" action="{REDIRECT}">{inputs}</form></body></html>"""


@app.post("/complete")
def complete():
    p = PENDING.pop(request.form.get("tx", ""), None)
    if not p or p["exp"] < time.time():
        abort(400, "transaction expired")
    if request.form.get("decision") != "approve":
        return post_back({"error": "access_denied", "state": p["state"]})
    acr = next((a for a in p["acr"] if "possession" in a or "inherence" in a), p["acr"][0])
    amr = "swk" if "possession" in acr else "face"
    now = int(time.time())
    claims = {"iss": ISSUER, "aud": p["aud"], "sub": p["sub"], "iat": now, "nbf": now,
              "exp": now + 300, "acr": acr, "amr": [amr]}
    if p["nonce"]:
        claims["nonce"] = p["nonce"]
    token = jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": KID, "x5t": KID})
    return post_back({"id_token": token, "state": p["state"]})
EOF
ls -l ~/app.py ~/requirements.txt
```

## Step 2: Create the web app

```bash
source ~/eam.env
az group create -n $RG -l $LOC
az appservice plan create -g $RG -n plan-eam --sku B1 --is-linux
az webapp create -g $RG -p plan-eam -n $APP --runtime "PYTHON:3.12"
az webapp update -g $RG -n $APP --https-only true
az webapp config set -g $RG -n $APP \
  --startup-file "gunicorn --bind=0.0.0.0 --timeout 600 app:app"
```

## Step 3: Register the app in your demo tenant

Create the registration, grant consent and save the IDs:

```bash
source ~/eam.env
APPID=$(az ad app create --display-name "EAM Demo Provider" --sign-in-audience AzureADMyOrg \
  --web-redirect-uris https://$APP.azurewebsites.net/authorize --query appId -o tsv)

# Microsoft Graph delegated permissions: openid, profile
az ad app permission add --id $APPID --api 00000003-0000-0000-c000-000000000000 \
  --api-permissions 37f7f235-527c-4136-accd-4a02d197296e=Scope 14dad69e-099b-42c9-810b-d002981feec1=Scope
az ad sp create --id $APPID
sleep 30
az ad app permission admin-consent --id $APPID

TID=$(az account show --query tenantId -o tsv)
echo "APPID=$APPID" >> ~/eam.env
echo "TID=$TID" >> ~/eam.env
echo "App ID: $APPID   Tenant ID: $TID"
```

## Step 4: Create the signing certificate and apply all settings

```bash
source ~/eam.env
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem \
  -days 365 -subj "/CN=$APP-signing"

az webapp config appsettings set -g $RG -n $APP --settings \
  ISSUER=https://$APP.azurewebsites.net \
  APP_ID=$APPID \
  TENANT_ID=$TID \
  SIGNING_KEY_PEM="$(base64 -w0 key.pem)" \
  SIGNING_CERT_PEM="$(base64 -w0 cert.pem)" \
  SCM_DO_BUILD_DURING_DEPLOYMENT=true \
  --output none
rm key.pem

# Confirm all 6 settings are present
az webapp config appsettings list -g $RG -n $APP --query "[].name" -o tsv
```

You should see six names: ISSUER, APP_ID, TENANT_ID, SIGNING_KEY_PEM, SIGNING_CERT_PEM and SCM_DO_BUILD_DURING_DEPLOYMENT.

## Step 5: Deploy the code

```bash
source ~/eam.env
cd ~
rm -f app.zip
zip -j app.zip app.py requirements.txt
az webapp deploy -g $RG -n $APP --src-path app.zip --type zip
```

## Step 6: Check that it is running

```bash
source ~/eam.env
curl https://$APP.azurewebsites.net/
curl https://$APP.azurewebsites.net/.well-known/openid-configuration
curl https://$APP.azurewebsites.net/.well-known/jwks
echo "Discovery URL: https://$APP.azurewebsites.net/.well-known/openid-configuration"
echo "App ID:        $APPID"
```

Expected results:

1. The message "EAM demo provider is running."
2. The discovery JSON, with an issuer of `https://<your-app>.azurewebsites.net` and no trailing slash.
3. A key with x5c filled in.

The first request after a deployment can take 30 to 60 seconds while the app starts. If you get errors, run `az webapp log tail -g $RG -n $APP` to see why.

## Step 7: Add the external method in Entra (demo tenant)

1. In the Entra admin center, go to Entra ID > Authentication methods > Policies > Add external method.
2. Name: for example, Contoso Demo MFA. Users see this name on the sign-in screen.
3. Client ID: the `$APPID` value.
4. Discovery endpoint: the discovery URL from Step 6.
5. App ID: the `$APPID` value.
6. Confirm admin consent is granted (it was granted in Step 3; grant it here if the page asks).
7. Turn Enable on, target a demo group such as EAM Demo Users, and save.

## Step 8: Create the Conditional Access policy

1. Go to Entra ID > Conditional Access > New policy.
2. Users: the demo group.
3. Target resources: one demo app, for example Office 365 or My Apps.
4. Grant: Require multifactor authentication. Do not use an authentication strength, because external MFA methods do not satisfy it.
5. Set the policy to On (or Report-only first if you prefer).

## Step 9: Test the demo

1. Use a demo user in the group who has no other MFA methods registered; otherwise Entra may offer Authenticator first.
2. Open an InPrivate window and sign in at https://myapps.microsoft.com with the user's password.
3. If prompted, choose your method (for example, Contoso Demo MFA). You are sent to your app's Approve / Deny page.
4. Approve should complete the sign-in; Deny should block it.
5. Check the result under Sign-in logs > the sign-in > Authentication details. Your external method should appear as the second factor.

## About the AMR claims returned

The provider returns exactly one amr value, chosen from the acr value Entra requests. After a password sign-in, Entra normally requests possessionorinherence, so the provider returns acr possessionorinherence with amr ["swk"] (proof of presence of a software-secured key, a possession factor). If the request names only an inherence-based acr, the provider returns amr ["face"] instead. To match a different demo experience, change the amr line in app.py: for example otp for a TOTP code, or fpt for a fingerprint prompt. The value's factor type must be allowed by the requested acr.

## Design notes and limits

The signing key is stored as an encrypted App Service setting for ease of deployment. Anyone who can manage the web app can read the key, which is acceptable for a demo but not for production. A production design would keep the key in Key Vault behind a private endpoint, with the web app connected to the same virtual network.

Pending sign-ins are held in memory, so keep the app on a single instance. The Approve button is the only check performed.

## Cleanup after the demo

```bash
source ~/eam.env
az group delete -n $RG --yes --no-wait
az ad app delete --id $APPID    # run this signed in to the demo tenant
```

In the tenant, also delete the external method and the Conditional Access policy.
