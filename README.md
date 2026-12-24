# armada-matrix-bridge

A Matrix appservice that bridges [Armada](https://armada.buzz) communities to
Matrix. Armada runs on [Concord](https://github.com/concord-protocol/concord):
end-to-end encrypted communities on Nostr. This bridge joins a community as a
member and bridges its channels to Matrix rooms, in one of two ways:

- **Linked rooms (the usual way).** You keep your existing Matrix room and
  link it to one Armada channel, like most Matrix bridges' "plumbed" rooms.
  The bot changes none of the room's name, settings or permissions:
  1. On Armada, invite the bridge's npub to the community.
  2. Invite `@armadabot:<server>` to the Matrix room and send `!armada link`
     there (room moderators only). The bot replies with a code.
  3. In the Armada channel, someone who can manage channels posts
     `/bridge link <code>`.
- **A whole community as a space.** Send the bot `bridge <invite link>` in a
  DM: it builds a Matrix space with a room per channel and keeps it in step
  with Armada as channels are created, renamed, reordered and deleted.

Either way:

- **Everyone keeps their own identity.**
  - Each Armada member is a separate Matrix user (`@armada_npub1…`), with the
    name and picture from their profile, or the Nickname and picture they go
    by in that community.
  - Each Matrix user posts to Armada under their own Armada key. The key is
    derived from their MXID, so it's stable without being stored. It goes by
    their Matrix name and avatar as its Nickname in the community.
  - No messages arrive as "the bridge says X said Y".
- **Both sides must agree.**
  - A Matrix user starts a bridge (everyone, or only the users the operator
    allows).
  - Nothing crosses until someone in the Armada community who can manage
    channels approves it there (`/bridge link` or `/bridge approve`).
  - Armada admins can scope or revoke the bridge at any time.
- **Matrix end-to-end encryption.** Every Armada member speaking in an
  encrypted room has their own cross-signed device.
- **Locked-down communities.** The bridge can give every Matrix user a Role,
  as a verification bot does on Discord (see [Roles](#roles)).

## What is bridged

| Armada | Matrix |
|---|---|
| Message (kind 9), markdown, spoilers, `nostr:` mentions | `m.text` with HTML and pills; `/me` is an `m.emote` |
| Shared time (a `time` tag or `<t:…>`) | The moment in UTC, as text |
| Role mention (`@Role` and a `role` tag) | `@Role` text that pings the Matrix users holding the Role; `@Role` written on Matrix pings it on Armada where its writer may |
| Inline reply (NIP-C7 `q`) | Reply |
| Thread reply (kind 1111) | Thread |
| Attachment (NIP-92 `imeta`, client-encrypted) | `m.image` / `m.video` / `m.audio` / `m.file` (encrypted in encrypted rooms); a covered one is a file named `SPOILER_…` |
| Custom emoji: a community's own, which are encrypted (CORD-04 §11), or public (NIP-30) | Inline emoticons, copied to the homeserver; one from Matrix is public on Armada |
| Reaction (kind 7) | `m.reaction`, with a custom emoji's image (MSC4027) |
| Edit (kind 3302), of a message's files too | `m.replace`, a redaction for a file it takes away, and a reply for what it adds |
| Delete (kind 5), by the author or a moderator | Redaction |
| Typing (kind 23311) | Typing |
| Poll (kind 1068) | Its question and options as text, both ways |
| Disappearing messages (CORD-08) | Redacted on Matrix when they expire on Armada |
| Kick or ban of a member | Their Armada user is removed from the rooms; a ban also redacts what they posted |
| Nickname and its picture (CORD-04 §10) | Their Armada user's name and avatar in that community's rooms; a Matrix user's name and avatar are their puppet's |
| Channels, names, order, community name/description/icon | Rooms, names, space order, space name/topic, and its avatar when it is made |

Every Matrix → Armada message carries a NIP-48 `proxy` tag linking back to its
Matrix event, which Armada shows as a "via Matrix" pill.

Redactions only cross to Armada when someone redacts their own message. A
Matrix moderator has no authority over Armada history, so redacting someone
else's message only hides it on Matrix.

## Roles

A community that requires approval to post, or opens channels only to a
Role, lets Matrix users in the way it lets anyone in: a Role. The bridge
grants it when a Matrix user first speaks, so you can give a "Matrix" (or
"Bridged") Role the channels you want bridged.

- **Which Role.** The one set with `/bridge role <name>`; otherwise a Role
  named "Matrix", otherwise one named "Bridged". `/bridge role off` gives
  none, `/bridge role auto` goes back to the names, and `/bridge role` says
  what's set and whether the bridge can grant it.
- **What the bridge needs.** A Role with **Manage roles**, ranked above the
  Role it hands out. Armada's readers judge the bridge's Grants like anyone's,
  so it can't grant more than that.
- **Only plain Roles.** A Role with moderation or management permissions is
  never granted, and setting a Role takes Manage roles above it yourself.
- **Writer keys.** In a community that requires approval to post, a newly
  approved user's writer key comes from a moderator's Armada app, as it does
  for everyone. Until it arrives, their messages stay on Matrix and the room
  is told why.

## Consent and privacy

Concord communities are end-to-end encrypted. Bridging copies their messages
onto a Matrix homeserver, so:

- **Approval happens on Armada.** A linked room is bridged only once someone
  holding **Manage channels** posts its code with `/bridge link` in the
  channel; codes work once, within 24 hours. A community the bot was invited
  to but where nothing gets linked stays idle. For whole spaces, a Matrix user
  with an invite link asks to bridge a community. `bridge <invite>` only joins the community and shows
  an approval code. Nothing is relayed in either direction until a member
  holding **Manage channels** (or the owner) posts `/bridge approve <code>` in
  one of its channels. Requests nobody approves within 7 days are dropped, and
  each Matrix user may have 3 waiting at once.
- **Private channels are opt-in.** Channels everyone on Armada can see are
  bridged after approval. A private channel, or one only some Roles can see,
  is bridged only when an Armada admin runs `/bridge include` inside it. Its
  room topic warns that everyone in the room can read it. A voice channel's
  chat gets a room like any other.
- **Armada stays in control.**
  - `/bridge exclude` stops a channel and `/bridge revoke` stops everything.
  - Kicking the bridge's npub, banning it, removing it in a key rotation, or
    dissolving the community all stop the bridge too.
- **Matrix rooms are invite-only.** The space and its rooms are private, and
  portal rooms only admit members of the space.
- **What Matrix still sees.** In unencrypted rooms the homeserver stores
  plaintext. Set `[encryption] default = true` for new rooms, or enable
  encryption in a room. Custom emoji are stored unencrypted even then, as
  Matrix has no other kind.
- **What becomes public on Nostr:**
  - the bot's profile, DM relay list (10050), and command manifest (10304).
  - the images of custom emoji from Matrix, uploaded to Blossom as they are.
    Attachments are encrypted first.
  - Matrix users' names and avatars stay inside the community: each puppet's
    is its Nickname, sealed on the Guestbook, the avatar encrypted on Blossom.
  - Message content never leaves the encrypted Concord streams.

## Armada commands

Post these in any channel of a bridged community.

| Command | Who | Effect |
|---|---|---|
| `/bridge link <code>` | Manage channels | Link this channel to the Matrix room the code came from |
| `/bridge unlink` | Manage channels | Unlink this channel's Matrix room |
| `/bridge approve <code>` | Manage channels | Start bridging (the code is shown on Matrix) |
| `/bridge status` | Anyone | Show what is bridged |
| `/bridge include` | Manage channels | Bridge this channel (required for private channels) |
| `/bridge role [<name> \| off \| auto]` | Manage roles | Choose the Role Matrix users are given (see [Roles](#roles)) |
| `/bridge exclude` | Manage channels | Stop bridging this channel |
| `/bridge revoke` | Manage channels | Stop bridging the community |

`approve`, `include` and `exclude` are for whole-space bridges.

## Matrix commands

In a room you want to link (after inviting the bot):

| Command | Who | Effect |
|---|---|---|
| `!armada link` | Room moderators with `bridge` permission | Get a code to post with `/bridge link` in the Armada channel |
| `!armada unlink` | Room moderators | Stop bridging this room |
| `!armada status` | Anyone | What this room is linked to |

Moderators are users at or above the room's `state_default` power level
(usually 50). Kicking the bot also unlinks the room. Invite it to the chat room
itself, not to a space: it leaves spaces and says so in a DM. The bot needs to be able
to invite (to bring in Armada members), and members at the default level need
to be able to send messages; `!armada link` says if either is missing.

For whole-space bridges, send these in a direct message with the bot. The `!armada` prefix is optional
there.

| Command | Who | Effect |
|---|---|---|
| `bridge <invite link>` | Anyone | Join a bridged community's space; with `bridge` permission, ask to bridge a new one |
| `list` | Anyone | Bridged communities whose space you're in |
| `status <community>` | Space members | One community's state |
| `invite <community> <@user:server>` | Space members | Invite someone into its space |
| `unbridge <community>` | Managers | Stop bridging and leave the community |

`<community>` is the start of its id or its name. A community's **managers**
are whoever bridged it and anyone with power level 100 in its space. Other
people's communities are invisible: commands answer "No such community".

"Anyone" means anyone allowed by `[permissions]`, which also decides whose
messages are bridged at all. Only users given `bridge` there can bridge new
communities; `"*" = "bridge"` lets anyone. Users given `admin` also manage
every community from Matrix; most deployments need none.

## Operator commands

The bridge needs no Matrix admin account. Whoever runs it manages every
community from the host, over a Unix socket (`control_socket`, only usable by
the bridge's user and root):

```sh
armada-matrix-bridge -c config.toml list        # every community, with who requested it
armada-matrix-bridge -c config.toml status <community>
armada-matrix-bridge -c config.toml invite <community> @user:server
armada-matrix-bridge -c config.toml unbridge <community>
```

## Setup

You need a recent Synapse and PostgreSQL. Encryption also needs the
Synapse experimental features listed below.

```sh
cargo build --release
cp config.example.toml config.toml    # edit: homeserver, database, master_secret
./target/release/armada-matrix-bridge -c config.toml generate-registration
```

Add the registration file to Synapse:

```yaml
app_service_config_files:
  - /path/to/registration.yaml
# Only for [encryption] enabled = true:
experimental_features:
  msc2409_to_device_messages_enabled: true
  msc3202_transaction_extensions: true
  msc4190_enabled: true
```

Restart Synapse, then run the bridge:

```sh
./target/release/armada-matrix-bridge -c config.toml
```

Start a direct message with `@armadabot:your.server` and send it an Armada
invite link. `deploy/` has a systemd unit and a Dockerfile.

**Back up `master_secret` and `crypto/`.**

- `master_secret` derives every Matrix user's Armada identity and seals the
  community keys in the database.
- `crypto/` holds each bridged user's Matrix device. Losing it means new,
  unverified devices, and encrypted history the bridge can no longer read.

## How it works

The workspace has three crates.

- **`crates/concord`** is a sans-IO implementation of Concord: key derivation,
  stream wraps, the Control Plane fold (both Rosters, Roles v2 with channel
  overwrites and Categories, Writers ledgers, banlist, pins, signals), the
  per-post judge, invites, Direct Invites, access deliveries, rekeys and
  Refoundings, the guestbook, chat rumors and attachments.
  - It is a port of Armada's `src/concord/lib`, shared with
    armada-discord-bridge, and checked against Vector's fixtures too.
  - It is tested against vectors produced by Armada's own TypeScript
    (`tools/vectors/gen.ts`), so it is byte-compatible with the app.
- **`crates/relay-pool`** is a Nostr relay pool.
  - It answers NIP-42 for every derived stream key, which relays that gate
    gift wraps require.
  - It keeps subscriptions alive across reconnects, packs them into a few
    REQs per connection, and re-sends one a relay closed for a transient
    reason. Shared with armada-discord-bridge.
- **`crates/armada-matrix-bridge`** is the appservice. Each community is one actor
  task, so its Nostr traffic and its Matrix rooms are handled in a single order.
  - **Joining:** before joining, it checks the invite's root against the
    owner's anchor on the community's own plane (CORD-05 §1), and refuses a
    community that banned it or was dissolved.
  - **Startup:** the bridge reads the Control Plane, the Guestbook, every
    access plane and every rekey address whole, follows any Refoundings,
    restores its own Join if it was lost, catches up on chat from its cursor
    (leaving out what was deleted meanwhile), and reconciles the space with
    the fold.
  - **Rotations:** it follows Refoundings and private-channel rekeys as a
    member, adopting new keys when its blob is in a rotation and converging on
    a lower sibling root. When a rotation that carries blobs leaves it out, it
    pauses: no chat crosses either way, but it keeps following the community,
    and resumes when a later rotation or an Armada member's Direct Invite
    takes it back in. Private channel keys sent by Direct Invite or on a
    channel's access plane are taken only where the fold stands behind them,
    and a channel made private is followed before its key arrives. Where it
    may read a private channel's history, the earlier epochs a member hands
    it read-only (CORD-03 §5) are read too.
  - **Judging:** it relays only what Armada shows: no posts from a Timeout, a
    pause, a departed writer, or a read-only channel's non-writers, and no
    reaction from someone without Add Reactions. What doesn't stand yet waits
    and is judged again as the ledger, Roster or Guestbook moves; what stops
    standing in a restricted channel is redacted. From Matrix it sends only
    what Armada will take, at a restricted channel's writer address (with a
    whole or scoped certificate) when the sender holds its key.
  - **Deleted channels:** when Armada deletes a channel, its room stays on
    Matrix as an archive, and the bridge deletes the wraps it sent there from
    the relays (by the owner key each was given, CORD-01 §Deletions) and the
    files it uploaded for them that nothing else names, one a second.
  - **Storage:** community keys are kept in Postgres, sealed with AES-256-GCM.
    Control, guestbook, rekey and access wraps are stored as received
    (ciphertext) and re-folded on start.

## Development

`dev/` has a local stack: Synapse and Postgres in Docker, plus helper scripts.

- `tools/armada-sim/sim.ts` creates and drives a real Armada community through
  Armada's own library.
- `crates/e2ee-probe` is an encrypting Matrix client.

See `dev/README.md`.

```sh
cargo test --workspace
cargo clippy --workspace --all-targets
bun tools/vectors/gen.ts > crates/concord/tests/vectors/armada.json   # run from an Armada checkout
```

## Not yet

- **Votes in polls** aren't bridged.
- **Zaps, calendar events, voice/video calls and Mini Apps** aren't bridged.
- **Double puppeting:** Matrix users posting under their own existing Armada
  key, instead of a derived one.
- **NIP-29 / Buzz:** relay-hosted groups aren't supported, only Concord.

## License

AGPL-3.0-only.
