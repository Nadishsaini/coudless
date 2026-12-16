# Cloudless prototype

A local-first messaging prototype. The browser keeps each identity's data in
an isolated vault directory. When launched with `launcher.bat` or
`server.ps1`, the default vault is the project folder on the USB drive
(`Horizon/Vault_Default` is used as the browser-side fallback when no local
server is available). Settings can switch to another local folder. Each vault has its own identity, contacts, chats, encrypted
mirror records, and mirror-key namespace. Messages are sent in plain text;
contacts need only a Cloudless ID.

The relay runs locally at `http://127.0.0.1:4173`. It accepts plain-text
packets, holds undelivered messages in memory for up to five minutes, and
forwards them when the recipient polls. Packets stay queued until the client
confirms it has saved the message to the recipient's active vault. Queues are limited
to 100 packets per device and 256 packets total. It has no database, logging, or
message-persistence code. Stopping the relay clears its queues.

## Run

For the simplest USB workflow, double-click `launcher.bat`. It starts the
local server and opens Cloudless automatically at
`http://127.0.0.1:4173`. Keep the USB connected while using the app.

From the project folder, start the relay with Node.js 18 or later:

```text
npm start
```

On Windows, you can run the PowerShell relay instead; Node.js is not required:

```powershell
.\server.ps1
```

If script execution is restricted, run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\server.ps1
```

Leave the terminal open while testing. Open `http://127.0.0.1:4173` in two
different browser profiles on the same computer. This local PowerShell relay
does not accept connections from other computers.

## Zero-config live demo mode (text only)

The app ships with a public, publishable Supabase demo configuration and uses
Supabase Auth plus a database-backed pending-message queue, with Realtime
Broadcast as the fast path. Anonymous sign-ins must be enabled in the project.
On startup,
the app joins the saved `demo` room and shows a room-code field. Open the app
on two devices, use the same room code, and the devices discover each other
automatically. Select the discovered contact and send a message.

For a hosted demonstration, serve `public/` over HTTPS. The local Node or
PowerShell relay remains available as a fallback for same-machine testing.
Advanced users may override the demo connection with `supabaseUrl` and
`supabaseKey` URL parameters or a complete `public/supabase-config.js`.

The direct browser broadcast uses public topic names based on Cloudless IDs.
Only someone who knows a recipient's ID can subscribe to that topic, so do not
treat this transport as private or end-to-end encrypted. Messages are also
queued in Supabase until the recipient acknowledges them, so a temporary
disconnect no longer loses a message. The local relay remains available as a
fallback.

Supabase Realtime mode is text-only; images/videos and the five-minute-after-view
media rule are not implemented.

This is a prototype, not a strict “cloud stores nothing” deployment. Message
bodies are sent in plain text and can be read by the relay/provider. There is
no end-to-end encryption, contact-approval system, or app-level rate-limit.
Supabase Realtime Broadcast is configured without database message persistence,
but that alone is not a guarantee about provider operations, transient buffers,
or logs. Review the provider's retention and logging controls before using real
personal data.

## Local storage and vaults

The local server only serves the app on the current computer. For messages
between devices, copy the same project folder to each device. Every copy uses
the built-in demo connection and connects directly from the browser; no
Supabase CLI, Edge Function, database migration, or native installation is
required.

The project folder may live on a USB drive. On each Windows computer, open the
same app copy in Chrome or Edge. You may use the included local server, or any
static HTTPS host. The app connects to Supabase Realtime directly; the local
server is only needed for local relay fallback and browser folder permissions.

Cloudless creates a device ID automatically in the default vault. With the
launcher, this identity is stored in the project folder's vault files so it
travels with that USB copy. Select
**Choose or create another vault** to grant access to a writable folder. The
browser requires this one-time selection because a web page cannot discover
arbitrary local folders. Switching vaults flushes and unloads the prior
identity, contacts, keys, and chat context before loading the new directory.
The first time a folder is selected, Cloudless asks for an account name and
saves that name locally with the folder handle. Later, use **Switch vault** to
choose the named profile without browsing for its files again.

For a two-device test on one computer, open the app in two separate browser
profiles and use the same room code. The room adds each peer as a contact
automatically.

For devices in different locations, copy the project folder to each computer
or USB drive and start it there as above. Make sure each device has internet
access and has its own Cloudless ID and vault directory. Enter the same room
code on both devices and keep Cloudless open while sending. The vault holds
the app and local chat files; Supabase Realtime sends text between devices. It does not
store offline messages, so the recipient must be connected to receive them.

Vault sync writes `users.json`, `contacts.json`, `messages.json`, and
`settings.json`, plus a `chats` folder containing one `<Cloudless-ID>.json`
file per contact. Each conversation file includes that contact and their
messages in chronological order. On reconnect, Cloudless reads the per-contact
files and merges them with the local mirror and aggregate message file.
Vault-exported message files are plain text.

In local mode, to add a contact, exchange Cloudless IDs directly. Use
**Settings → Copy device ID** to share this device's ID, then add that ID on
the other device. There is no account lookup or centralized contact directory
in local mode.

Sent and received messages and contacts are kept in the encrypted,
vault-scoped browser mirror, so the conversation remains available after a
refresh. Messages are also saved to the active vault's conversation files in
chronological order. Selecting another vault switches to a separate mirror
namespace; conflicting records use the latest `updatedAt` or message timestamp.

## Prototype limitations

- The local relay binds to `127.0.0.1` and is not reachable from other devices.
  Supabase cloud mode requires a reachable HTTPS static host and a configured
  Supabase project.
- In local relay mode, packets are delivered by polling and expire after five
  minutes; there is no relay authentication, contact discovery, end-to-end
  encryption, or guarantee of delivery. The relay and anyone able to inspect
  its traffic can read message contents.
- Keep the recipient's active vault available while waiting for messages. If a
  message is not saved before its five-minute relay expiry, it can be lost.
- Browser folder access requires Chrome or Edge. The encrypted local mirror
  is device/browser-specific; use a selected vault folder for portability and
  backup.
