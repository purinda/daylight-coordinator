# How a client device finds and connects to a Mac

You’ve paired a client device with your Mac on the same network. A client
device is whatever you connect from: a Mac, an iPad or an iPhone. Later it’s
on another network. It needs a way to find the Mac’s current internet
address. You also want to know that the Mac answering there is yours.

Daylight’s coordinator helps the two find each other. **Each checks the
other’s identity using the pairing they made on the same network.** The
desktop then goes directly between them, keeping the bandwidth needed for a
4K stream off the coordinator.

## What works today

| Capability | Current status |
| --- | --- |
| Find a host on the same account | Account-enabled builds list online Macs after sign-in. |
| Ask a host to connect | The coordinator queues a client’s signed request for the host’s listing, delivers it only to that host and passes back the host’s signed answer. Cross-network tests with the app are pending. |
| Connect two paired devices | Two endpoints on one Mac exchanged encrypted messages and video packets directly. Tests across different routers are still pending. |
| Use the desktop over that connection | A signed-in Mac can offer **Try Over the Internet** after a local connection fails. Tests on one Mac cover the prompt, a direct desktop with generated video, input, audio and sharing. iPad and iPhone can’t use this route yet. |
| Sign in to an account | Apple is the only sign-in option. Live Apple and off-LAN verification are pending. |

## What signing in does

A Mac can discover and pair with computers on the local network without
an account. Sign in with Apple on both devices to list active hosts across
networks. Daylight asks for no email address or name. Apple returns a
unique identifier for this account. The coordinator derives an account
key from it and issues a separate 30-day session to each Mac.

The Mac keeps the session in its local Keychain. The coordinator stores
the account key and a digest of the session credential in SQLite. The
HTTPS gateway handles these requests and sees their contents. Desktop
streams, input, file data and clipboard contents travel directly between
the paired Macs.

Sign Out removes the account directory and internet connection option.
Local pairings remain intact. When offline, the Mac can forget its saved
session but the server cannot revoke it until contacted or until it expires.
Removing Apple access in Apple Account settings does not currently revoke
an issued Daylight session immediately.

## How the two find each other

The directory answers “Which of my Macs recently reported that it was
hosting?” It also passes on a request asking one of those Macs to meet, and
that Mac’s answer. Neither device can see its own public address, because its
router chooses it. Each asks a public STUN server, which only answers “Which
address did this come from?” The coordinator isn’t involved in that.

```text
          Public STUN server             Coordinator
          tells each its own         passes on the signed
           public address            request and answer
                (UDP)                      (HTTPS)

     Client device  <----------------------------->  Mac
                      Direct encrypted channel
```

1. **Find the Mac.** While signed in and hosting, the Mac publishes its name
   and device ID. The client device checks for hosts while its list is active.
   Both refresh about every 10 seconds. When hosting stops, the Mac asks the
   directory to remove it. If the Mac loses power, the listing expires
   30 seconds after its last update. The client sees that change on its next
   successful refresh. A listing alone grants no access.
2. **Ask the Mac to meet.** **Connect** tries the local network first.
   If the paired Mac doesn’t respond and it’s online on your account,
   Daylight asks whether to try over the internet. **Cancel** ends the
   attempt. If you agree, the client learns its public IPv4 address and UDP
   port from the STUN server. It signs them with the key from your pairing,
   along with the time, the Mac’s device ID and the fingerprint of a fresh
   connection certificate, and leaves this request with the directory.
3. **Answer.** While hosting, the Mac keeps one poll open to the directory and
   receives the request as soon as it arrives. It checks the signature against
   its saved pairing and ignores anything else. It then learns its own public
   address the same way, signs it with its own fresh fingerprint and leaves
   that answer with the directory. The client is waiting for it and checks its
   signature too. The directory interprets neither message. It drops both
   after 30 seconds, or sooner if the Mac stops hosting.
4. **Connect.** Both send small UDP packets directly to each other, which opens
   the way through both routers. They then open a QUIC connection using TLS 1.3.
   Each checks that the other presents the certificate identified in its signed
   message. Hosting permissions remain on the Mac.

## What “Online” means

**Online** means a Mac has recently reported that it’s hosting. A saved Mac
gets a status beside its existing name. A new one appears under **On your
account**. The first pairing happens with both devices on the same local network.
Even if two hosts use the same name, Daylight checks the identity it saved
when you paired. Each host keeps its own permissions for control and sharing.

**Allowed Local IP** limits local pairing and local connections. An internet
connection uses the saved pairing and device permissions regardless of the
client’s public IP. You can reconnect after moving from Wi-Fi to a mobile
hotspot without editing the host’s settings. To block a device on both routes,
turn off its connection access in **Paired Devices**. A refusal on the local
network never triggers an internet retry.

If the directory is unavailable, Daylight removes the online indicators and
offers **Retry**. The computers you saved on that Mac stay available for
local connections. Stopping hosting or removing a device’s access also
closes its active direct link.

## Why video and control use different delivery rules

A missing control message may change the meaning of the next message. The
direct connection carries these messages in order and retransmits lost data.
A video frame has a short deadline. Waiting for every late packet can make
the remote desktop feel sluggish. Daylight sends video in small independent
packets on the same encrypted connection. Extra recovery packets let the
receiver repair some losses. When a frame can no longer be reconstructed,
the receiver can resume at a fresh, independently decodable frame.

In a loopback test the Mac used the directory and a local STUN server to
start a direct session and decoded generated 1440p video at about 60 fps.
The host can lower the bitrate as loss and delay rise. Measurements across
real networks are still pending.

## Why connections can fail

Home routers often translate outgoing addresses and ports. Sending packets
from both ends can open a path back through each router, a technique called
UDP hole punching. Some routers choose a different port for each destination.
Some networks block UDP entirely. Either can prevent the two from connecting,
even when the Mac appears in the directory.

The current design supports IPv4 and has no relay fallback. That keeps
the coordinator out of the session data path at the cost of reachability
on restrictive networks. An outage of the coordinator or the STUN server can
prevent a new connection over the internet. Local pairing
and local network sessions work independently of the directory.

## What the coordinator can see

- **Directory.** The service knows which sessions share an account,
  the host’s name and device ID, and when the host checks in. Devices on
  that account receive just the names and IDs of current hosts. Only the
  publishing credential can edit a live listing. Another device on that
  account can reuse an expired ID, so the Macs always need their local
  pairing records to establish trust.
- **Requests and answers.** The directory holds each for up to 30 seconds.
  It knows which device sent it, to which listing and when. Daylight signs
  both but doesn’t encrypt them beyond HTTPS. The coordinator never parses
  them, but a compromised coordinator or HTTPS gateway could read the two
  public addresses, the host ID, the issue time and an identifier derived from
  the two pairing certificates, which links repeated attempts by the same
  pair. Only the publishing device can collect a listing’s requests and answer
  them, and only the sender can read the answer or withdraw the request. The
  devices reject forged messages, and the host rejects expired and replayed
  requests.
- **Nothing from the STUN server.** Daylight uses Cloudflare’s public one. It
  sees the two public addresses, separately, and learns nothing about the
  account, the pairing or the other device.
- **Control channel.** The Macs retain the private keys. Assuming those
  keys and the devices stay secure, a compromised coordinator could
  misdirect probes or block a connection. It could neither impersonate
  a paired Mac nor read the encrypted control or video packets.

## How the service limits its work

Requests and answers expire after 30 seconds. Each device, each listing and the
whole service has a cap on queued requests. Each listing keeps at most one
poll for requests open, and each request one for its answer. At most 256 of
each kind wait across the service, and at most 4 polls for answers per device.
A waiting poll never holds the directory’s lock, so other directory requests
aren’t delayed while it waits.

Earlier builds of the app exchange addresses with the coordinator over
[UDP](../README.md#udp-rendezvous) instead, and the service still answers them.
It issues a short-lived cookie before accepting an address. Returning it shows
that packets can reach that address. The devices handle identity verification.
Fixed-size 408-byte requests and replies limit response size. Rate limits and
caps on registrations bound the work and memory spent on connection attempts.
Address registrations expire within 30 seconds unless renewed with fresh
details.

The optional owner dashboard shows current registrations, matched pairs,
rejected packets, uptime and matched attempts over the last hour and day.
A match means the coordinator passed each device of a pair the other’s address. The counts cannot tell the owner whether a connection
succeeded, how long it lasted or its bitrate.
The dashboard runs on a separate local port and requires the owner’s
credentials. Signing in to Daylight grants access only to your own list of
Macs. The owner API can also [estimate daily internet usage](dashboard.md#daily-internet-usage).
It counts accounts initiating requests and totals accepted requests by
network country when the gateway supplies one. It keeps up to seven UTC
days of aggregate counts in memory. These counters store no addresses or
individual connection records.

Restarting the service clears the listings, requests, answers, registrations
and history. Account sessions survive a restart when the database volume is
retained.

## For operators

The default setup listens only on the local machine. The directory and
owner dashboard are disabled by default and use separate credentials.

- [Configure Sign in with Apple](apple-auth.md)
- [Deploy to Kubernetes](kubernetes.md)
- [Run locally and configure the test directory](../README.md#run-locally)
- [Read the connection request contract and limits](../README.md#connection-requests)
- [Read the UDP protocol and capacity limits](../README.md#udp-rendezvous)
- [Set up the owner dashboard and interpret its counters](dashboard.md)
