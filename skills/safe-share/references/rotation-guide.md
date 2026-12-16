# A secret already leaked: what to do

Masking a copy does not help once the original was posted, sent, committed
or pasted somewhere you do not control. Assume anything public for even a few
minutes was copied: bots scan public repositories and paste sites
continuously.

## Order of operations

1. **Revoke or rotate first**, then clean up. Deleting a message or a commit
   does not revoke the key, and copies may exist (forks, caches, email).
2. **Replace it** in the places that use it (environment variables, secret
   manager, CI settings).
3. **Check usage logs** for activity you do not recognise since the leak.
4. **Remove the leaked copy** where you can (edit or delete the post; for
   Git history, rewrite history and force-push, and treat the key as leaked
   anyway).
5. **Prevent the next one**: keep secrets in environment variables or a
   secret manager, add `.env` to `.gitignore`, and gate commits with
   `shield.py scan --fail-on high` or a dedicated scanner.

## Where to rotate (common providers)

| Secret | Where to revoke |
|---|---|
| Anthropic API key | Claude Console: Settings, API keys |
| OpenAI API key | OpenAI platform: API keys |
| AWS access key | IAM console: Users, Security credentials (deactivate, then delete) |
| GitHub token | GitHub: Settings, Developer settings, Personal access tokens |
| GitLab token | GitLab: Preferences, Access tokens |
| Slack token or webhook | Slack app management page for the app |
| Stripe key | Stripe Dashboard: Developers, API keys (roll key) |
| Google API key | Google Cloud console: APIs and services, Credentials |
| npm / PyPI token | Account settings, Access tokens / API tokens |
| Database password | Change the user's password in the database and update clients |
| SSH or TLS private key | Generate a new key pair, replace the public key everywhere, remove the old one from `authorized_keys` or the certificate authority |
| Card number | Call the bank or freeze the card in the banking app |

Menu names change over time; if a path above is out of date, search the
provider's documentation for "revoke API key".

## What to tell the user

Be direct and calm: say which secret type leaked (by type and preview, never
the full value), that it must be rotated now, where, and that masking the
copy is still worth doing for anything shared later.
