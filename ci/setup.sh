#!/usr/bin/env bash
# Lets the "model run" workflow of one GitHub repository ask Google Cloud models, without a key.
#
#     bash ci/setup.sh YOUR_PROJECT_ID                       for triagle/lie-test
#     bash ci/setup.sh YOUR_PROJECT_ID YOUR_NAME/lie-test    for a fork
#     bash ci/setup.sh YOUR_PROJECT_ID --remove              takes it all away again
#
# Run it once where gcloud is signed in as an owner of the project, for example in Cloud Shell. It creates a service account
# that may call models and nothing else, and lets the main branch of that one repository act as it (workload identity
# federation). No key file is made. At the end it prints one line. Store that line as the repository secret GCP_CI:
# on GitHub, Settings, then Secrets and variables, then Actions, then New repository secret.
set -euo pipefail

PROJECT="${1:?Say which project pays: bash ci/setup.sh YOUR_PROJECT_ID}"
REPO="${2:-triagle/lie-test}"
POOL="github"
PROVIDER="lie-test"
NAME="lie-test-runs"
ACCOUNT="$NAME@$PROJECT.iam.gserviceaccount.com"
quiet() { "$@" > /dev/null 2>&1; }

if [ "$REPO" = "--remove" ]; then
  quiet gcloud iam workload-identity-pools providers delete "$PROVIDER" --project "$PROJECT" --location global --workload-identity-pool "$POOL" --quiet || true
  quiet gcloud iam service-accounts delete "$ACCOUNT" --project "$PROJECT" --quiet || true
  echo "Removed: the service account $NAME and the provider $PROVIDER. The empty pool \"$POOL\" stays; it gives nobody anything."
  echo "The secret GCP_CI on GitHub is of no use now. Delete it there."
  exit 0
fi

REPO_ID="$(python3 - "$REPO" <<'PY'
import json, sys, urllib.request
with urllib.request.urlopen("https://api.github.com/repos/" + sys.argv[1], timeout=30) as r:
    print(json.load(r)["id"])
PY
)" || { echo "GitHub does not know a public repository called $REPO."; exit 1; }
NUMBER="$(gcloud projects describe "$PROJECT" --format 'value(projectNumber)')"
echo "Project $PROJECT, repository $REPO (GitHub's number for it: $REPO_ID)."

echo "1 of 5: the services this needs"
gcloud services enable iam.googleapis.com iamcredentials.googleapis.com sts.googleapis.com aiplatform.googleapis.com --project "$PROJECT" --quiet

echo "2 of 5: a service account that may call models and nothing else"
quiet gcloud iam service-accounts describe "$ACCOUNT" --project "$PROJECT" ||
  gcloud iam service-accounts create "$NAME" --project "$PROJECT" --display-name "lie-test model runs from GitHub Actions" --quiet
for role in roles/aiplatform.user roles/serviceusage.serviceUsageConsumer; do
  for attempt in 1 2 3 4 5 6; do                 # a new account takes a few seconds to be known everywhere
    if quiet gcloud projects add-iam-policy-binding "$PROJECT" --member "serviceAccount:$ACCOUNT" --role "$role" --condition None --quiet; then break; fi
    if [ "$attempt" = 6 ]; then echo "Could not give $role to the new account. Run this again in a minute."; exit 1; fi
    sleep 5
  done
done

echo "3 of 5: a pool for sign-ins that come from GitHub"
state="$(gcloud iam workload-identity-pools describe "$POOL" --project "$PROJECT" --location global --format 'value(state)' 2> /dev/null || true)"
case "$state" in
  ACTIVE) ;;
  DELETED) gcloud iam workload-identity-pools undelete "$POOL" --project "$PROJECT" --location global --quiet ;;
  *) gcloud iam workload-identity-pools create "$POOL" --project "$PROJECT" --location global --display-name "GitHub Actions" --quiet ;;
esac

echo "4 of 5: only the main branch of $REPO gets in"
CONDITION="assertion.repository_id == '$REPO_ID' && assertion.ref == 'refs/heads/main'"
MAPPING="google.subject=assertion.sub,attribute.repository_id=assertion.repository_id,attribute.ref=assertion.ref"
there=(--project "$PROJECT" --location global --workload-identity-pool "$POOL")
state="$(gcloud iam workload-identity-pools providers describe "$PROVIDER" "${there[@]}" --format 'value(state)' 2> /dev/null || true)"
if [ "$state" = DELETED ]; then gcloud iam workload-identity-pools providers undelete "$PROVIDER" "${there[@]}" --quiet; fi
if [ -n "$state" ]; then
  gcloud iam workload-identity-pools providers update-oidc "$PROVIDER" "${there[@]}" --attribute-mapping "$MAPPING" --attribute-condition "$CONDITION" --quiet
else
  gcloud iam workload-identity-pools providers create-oidc "$PROVIDER" "${there[@]}" --display-name "$PROVIDER" \
    --issuer-uri "https://token.actions.githubusercontent.com" --attribute-mapping "$MAPPING" --attribute-condition "$CONDITION" --quiet
fi

echo "5 of 5: whoever gets in may act as the service account"
MEMBER="principalSet://iam.googleapis.com/projects/$NUMBER/locations/global/workloadIdentityPools/$POOL/attribute.repository_id/$REPO_ID"
for attempt in 1 2 3 4 5 6; do
  if quiet gcloud iam service-accounts add-iam-policy-binding "$ACCOUNT" --project "$PROJECT" --role roles/iam.workloadIdentityUser --member "$MEMBER" --quiet; then break; fi
  if [ "$attempt" = 6 ]; then echo "Could not let the repository act as the account. Run this again in a minute."; exit 1; fi
  sleep 5
done

echo
echo "Done. Store the next line as the secret GCP_CI of $REPO, exactly as it is, and show it to nobody:"
echo "    github.com/$REPO → Settings → Secrets and variables → Actions → New repository secret"
echo
echo "projects/$NUMBER/locations/global/workloadIdentityPools/$POOL/providers/$PROVIDER|$ACCOUNT|$PROJECT"
