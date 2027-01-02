# BetterLAN

System Link over the internet for PS4 and PS5.

BetterLAN is a payload that runs on your console and makes games think the other players are on your local network. Your game's LAN traffic gets picked up, sent through the BetterLAN relay, and handed to the other consoles, so you can play System Link / LAN games with people anywhere.

It isn't tied to any one game. It watches which ports the running game opens and works with those, so anything with LAN play should work.

## How it works

1. The payload finds the UDP ports your game has open and listens in on its LAN broadcasts.
2. Anything the game sends gets wrapped up and sent to the relay, which passes it to everyone else connected.
3. Traffic from other players gets handed back to your game from a local socket that stands in for each of them, so the game answers it like a normal LAN player.
4. Consoles tell each other which ports their games use, so joining a match on a different port than the lobby still works.
5. When two consoles can reach each other directly, the traffic skips the relay. The payload keeps checking both routes and uses the faster one.

## Features

- PS4 and PS5 from the same code
- Nothing to set up on the console, just load it and play
- Direct peer-to-peer connections when your network allows it, the relay when it doesn't
- Reconnects on its own if your internet or the relay drops
- Updates itself, and only installs builds signed with the right key
- Shows your NAT type, Wi-Fi signal and router ping on the relay's dashboard, and tells you on screen when your own network is causing lag

## Requirements

- A PS4 or PS5 that can run payloads, with an ELF loader running
- An internet connection. No port forwarding needed.
- Everyone you play with running BetterLAN too

## Using it

Send `betterlan-ps4.elf` or `betterlan-ps5.elf` to your console's ELF loader (port 9090 on PS4, 9021 on PS5). When you see **BetterLAN loaded**, start a game and host or join System Link like normal.

Only one copy runs at a time. Loading it again replaces the old one.

These are the only notifications it shows:

| | |
|---|---|
| **BetterLAN loaded** / **unloaded** | it started or stopped |
| **BetterLAN disconnected** / **reconnected** | lost the relay, then got it back |
| **BetterLAN update failed** | an update couldn't install, it'll try again later |
| **BetterLAN is already running** | an older copy wouldn't stop, so this one stepped aside |
| anything else | a message from the relay, like a heads up before a restart or a tip about your connection |

## Games that want PSN for LAN

Some games (Minecraft and others) won't open their LAN or System Link menu unless the console is signed in to PSN. When a game starts, BetterLAN patches that game's PSN checks (`sceNpGetState`, `sceNpIsPlusMember`, `sceNpGetAccountIdA` and the rest of the list in `include/nphook_list.h`) so they answer as a signed-in console with your local user name.

There's no plugin or `.sprx`, and nothing is written to the console. BetterLAN attaches to the game with [lib-ptrace](https://github.com/ps-payload-dev/lib-ptrace), maps a small hook image built from `nphook/` into it with [nineS](https://github.com/ps-payload-dev/NineS) and [elfldr](https://github.com/ps-payload-dev/elfldr-nxg), and points the start of each check at the hook. The image has no imports and starts no thread, so it only runs when the game makes one of those calls. The patches are in the game's own copy of the library and go away when the game closes.

- Every game is patched, even if the console really is signed in to PSN. BetterLAN can't check, because loading the console's own PSN library to ask gets it stopped by the system.
- To turn this off, create `/data/BetterLAN/nphook.off`.
- `[np]` lines in the log show what was patched, and every 30 seconds which checks the game has made. `status` on the control port shows it too.

## Building

lib-ptrace, elfldr and nineS are git submodules in `deps/`, so clone with `--recursive` (or run `git submodule update --init`). If they're missing, the build fetches them. Every build also updates lib-ptrace to its newest version.

You'll need the [PS4 payload SDK](https://github.com/ps4-payload-dev/sdk) and/or the [PS5 payload SDK](https://github.com/ps5-payload-dev/sdk). Set `PS4_PAYLOAD_SDK` / `PS5_PAYLOAD_SDK` to where they're installed, e.g. `export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk`.

```bash
make        # both
make ps4    # output/betterlan-ps4.elf
make ps5    # output/betterlan-ps5.elf
```

The relay address is `RELAY_HOST` in `include/betterlan.h`. If you build for your own relay, put your own update key in `include/update_key.h`.

## What gets sent to the relay

Your console type, MAC, local IP, firmware, the name and local user number of everyone signed in, the game you're playing, NAT type, Wi-Fi or wired and signal strength, and ping to your router. That's what makes lobbies, the dashboard and the connection tips work. Logs are only sent if the relay asks while troubleshooting.

## Debugging

Everything BetterLAN keeps on the console is in `/data/BetterLAN/`. Files older builds left loose in `/data` are moved there on start.

The log is written to `/data/BetterLAN/logs/current.txt` (the run before is `previous.txt`) and streamed live on port 9032:

```bash
nc <console-ip> 9032
```

Port 9033 is the control port. `ping`, `status` and `kill` work there.

**Nobody shows up in the lobby:** look for `[auto]` lines on both consoles and compare the ports. If they don't match, one game hasn't opened its LAN socket yet, so go into the System Link menu and check again.

**They show up but you can't join:** look for `[proxy] game port N -> peer port M` on the console that's joining. If it's there, BetterLAN delivered the join and the problem is on the game's side.

**Keeps disconnecting:** check `[net]` lines. Wi-Fi with a weak signal or a busy router is the usual cause, and the relay's dashboard will show it.

## License

GPL-3.0-or-later, see [LICENSE](LICENSE). Uses [Monocypher](https://monocypher.org) for update signatures.
