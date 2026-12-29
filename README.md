# Blacket Clan Dashboard (file-based storage)

This version does **not** need PostgreSQL, MySQL, or another database. It creates and updates two JSON files in the `data` folder:

- `data/users.json` — dashboard accounts, password hashes, permanent Blacket member IDs, and archived status.
- `data/invites.json` — one-time invitation records (only hashes of invitation codes are stored).

## Account behavior

- Accounts are linked to permanent Blacket member IDs, not usernames.
- A clan owner creates a one-time invitation for a current clan member.
- When a member leaves or is kicked, their account is archived, not deleted.
- If the same Blacket ID rejoins, their account is automatically restored with the original password and saved data.
- If a username changes, the account remains linked to the same ID.
- The server only archives accounts after a successful, validated Blacket response. Temporary API/network errors do not delete or archive accounts.

## Run locally

Requires Node.js 20+.

1. Extract the ZIP.
2. Open PowerShell in the folder containing `server.js`.
3. Run:

   ```powershell
   npm install
   Copy-Item .env.example .env
   notepad .env
   ```

4. Fill in `SESSION_SECRET`, `CLAN_NAME`, `BLACKET_COOKIE`, and `ADMIN_KEY`.
5. For local testing, keep `COOKIE_SECURE=false`.
6. Start:

   ```powershell
   npm start
   ```

7. Open `http://localhost:1000`.

The `data` folder and its JSON files are created automatically the first time the app starts.

## Create invitations

Use a REST client such as Bruno, Postman, or curl:

```bash
curl -X POST http://localhost:1000/api/admin/invites \
  -H "Content-Type: application/json" \
  -H "x-admin-key: YOUR_ADMIN_KEY" \
  -d "{\"username\":\"BlacketMemberName\"}"
```

The response contains a one-time `inviteCode`. Privately give it to that exact member. They register using their Blacket username, invitation code, and a new dashboard password. The dashboard password is separate from their Blacket password.

If a member's old account exists in archived state, creating another invitation is unnecessary: the old account is restored automatically when their same Blacket ID is detected in the clan again. They log in with their original dashboard password.

## Hosting notes

Your hosting provider must support Node.js and a **persistent writable disk**. The `data` folder must survive restarts and deployments. Some free hosting services use temporary filesystems that are wiped when an instance restarts; those are not suitable unless you attach persistent storage. If the host runs multiple app instances, local JSON files are not shared between them; use one instance or a shared persistent storage solution.

Back up the `data` folder regularly. Never upload `.env` or your private Blacket cookie to a public repository. Set `COOKIE_SECURE=true` on an HTTPS deployment.

## Security

- The Blacket cookie is a private credential. If it was ever shared publicly, rotate it by logging out and back in, then update `.env`.
- Keep `ADMIN_KEY` private. It is required to issue invitations.
- Invitation codes are single-use and tied to a specific member ID.
- The app uses Express's in-memory session store, so users may need to log in again after a server restart. User accounts themselves remain in `data/users.json`.
- This is a small single-server starter, not a multi-instance production storage system. Add backups and stronger operational protections before relying on it for important records.
