# Cloudless

Cloudless is a browser-first messaging app deployed as a static site on Vercel.
Supabase is the source of truth for Cloudless IDs, contacts, settings and chat
history. The app does not fall back to a local relay or local chat database.

## Deploy on Vercel

1. Push this repository to GitHub and import it in Vercel.
2. Keep the project root as the repository root. `vercel.json` configures
   `npm run build` and publishes only `dist/`.
3. Set the deployed Vercel URL in Supabase Auth's allowed redirect URLs.
4. Configure the Supabase project and run every SQL migration in
   `supabase/migrations/` in filename order.
5. Enable email OTP/magic-link sign-in and configure email delivery in
   Supabase Auth. Realtime must also be enabled.
6. Open the Vercel URL, sign in with email, then create a Cloudless ID and
   choose a recovery passphrase.

The static build copies only `index.html`, `app.css`, `app.js`, and
`supabase-config.js` from `public/`; JSON vault files and server code are not
published. `public/supabase-config.js` contains a publishable key, which is
designed for browser use. Never put a Supabase service-role key in the browser.
For a different Supabase project, update that file to its project URL and
publishable key.

## Accounts, IDs and cloud sync

Sign in with the same email address on each browser/device to access the
account's Cloudless IDs. One email account can hold multiple independent IDs;
use **Switch Cloudless ID** to change profiles or **Create new ID** in Settings
to add another. Each ID has its own contacts, settings and conversation history.

New visitors see a focused welcome and email sign-in screen; the messaging
workspace stays hidden until an ID is created or unlocked and its encryption
keys are initialized. Each ID has a separate recovery passphrase. The browser
derives an encryption key from it with PBKDF2 and encrypts the private profile
and chat history before syncing them. The passphrase is never sent to Supabase.
Keep it safe: losing it means the encrypted cloud profile cannot be recovered,
even with access to the email account.
When creating or unlocking an ID, users can opt to remember it on that browser.
The non-extractable encryption key is stored in IndexedDB; signing out removes
the remembered key.

Each ID also has a public display name, bio, and avatar. These details are
shared with signed-in Cloudless users; keep private information out of the bio.
The rest of the profile and chat history remain encrypted.

The optional custom status is saved in the encrypted profile and shared with
signed-in users while the ID is online. Presence changes to idle after five
minutes without interaction, and shows Discovery Room membership without
revealing the room code.

Messages are encrypted to the recipient's Cloudless ID using an ephemeral
ECDH key and AES-GCM before being placed in Supabase's delivery queue.
Recipients decrypt messages in their browser. The queue retains encrypted
messages until the recipient has saved them to their encrypted cloud history.
Group chats use the same end-to-end encryption: each invitation and message is
encrypted separately for every member, then delivered through the queue.
Group names, avatars, membership and message history are saved inside each
member's encrypted cloud vault. Membership is fixed after creation; a group
contains the creator and at least two selected contacts, with a maximum of 100
members. Delivery metadata still exposes sender and recipient device IDs to
Supabase.
Supabase can still see account/device identifiers, delivery metadata, and
traffic timing. Supabase also distributes recipient public keys; a malicious
provider able to replace those keys could undermine who a message is encrypted
to. This prototype is not a substitute for an independent security review.

The recovery passphrase protects a Cloudless ID's synced vault. It does not
replace email sign-in. Use the same ID and passphrase on another browser to
decrypt and sync that profile.

## Database setup

Apply the SQL migrations in `supabase/migrations/` in order. Together they
create account-owned encrypted vaults, multiple IDs per email account, public
device encryption keys, and Realtime updates for cross-browser sync. The newest
migrations raise the encrypted delivery-queue limit and authorize authenticated
users to join the Cloudless presence channel.
Disable **Allow public access** in Supabase Realtime settings so the private
presence channel's authentication policies are enforced.
The app uses the Supabase Auth session and Row Level Security; do not disable
RLS or expose a service-role key.

Signal Flare is enabled by the `20261218210000_signal_flares.sql` migration.
It uses authenticated account UUIDs for flare ownership and private Cloudless
device mappings for encrypted delivery. Open Frequency claims, reveal choices,
SOS cooldowns, and participant access are enforced by database RPCs and RLS;
flare chat message bodies are encrypted in the browser and deleted when the
20-minute room expires. SOS contacts must be registered Cloudless IDs.

In Supabase Auth, enable email OTP/magic links and set the site's URL plus the
Vercel production and preview URLs as allowed redirect URLs. Configure an
email provider/SMTP for reliable delivery. Anonymous sign-in is not used.

## Local development and data safety

Install Node.js 18 or later, then run `npm run build`. The generated `dist/`
folder is the exact static payload deployed by Vercel. Preview it with any
static web server over localhost/HTTPS; hosted functionality still requires a
configured Supabase project.

Old local relay/server scripts and JSON vault files may remain in the
repository for reference, but the browser app no longer uses them. Do not
commit real users, messages, contacts, settings or vault keys. `.gitignore`
excludes the root JSON vault files and `chats/` directory, while the build
allowlist prevents them from being published.

## Limitations

- Both users must have registered Cloudless IDs and an internet connection to
  exchange messages.
- Existing IDs created under the old anonymous sign-in flow are not
  automatically attached to an email account. Create a new ID under the email
  account; old local JSON data is not uploaded automatically.
- Chat text is end-to-end encrypted, but account/device IDs and delivery
  metadata are visible to Supabase. Room discovery is opt-in and reveals the
  participating Cloudless IDs to people who know the room code.
- Online/idle/Discovery Room presence and custom status are visible to all
  signed-in Cloudless users while the ID is active.
- The app currently supports text messages only.
