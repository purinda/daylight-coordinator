# How Daylight finds and connects two Macs

Imagine leaving your Mac Studio at home and taking your MacBook on a trip.
You’ve already paired them on your home network. Once you leave, the
MacBook needs a way to find the Studio’s current internet address. You
also want to know that the Mac answering at that address is yours.

Daylight’s coordinator helps the Macs find each other. **Each Mac checks
the other’s identity using the pairing you made at home.** The aim is to
send the desktop directly between your Macs, keeping the bandwidth needed
for a 4K stream off the coordinator.

## What works today

| Capability | Current status |
| --- | --- |
| Find a host on the same account | Account-enabled builds list online Macs after sign-in. |
| Ask a host to connect | The coordinator queues a client’s signed wake request for the host’s listing and delivers it only to that host. Cross-network tests with the app are pending. |
| Connect two paired devices | Two endpoints on one Mac exchanged encrypted messages and video packets directly. Tests across different routers are still pending. |
| Use the desktop over that connection | A signed-in Mac can offer **Try Over the Internet** after a local connection fails. Tests on one Mac cover the prompt, a direct desktop with generated video, input, audio and sharing. |
| Sign in to an account | Apple is the only sign-in option. Live Apple and off-LAN verification are pending. |

## What signing in does

A Mac can discover and pair with computers on the local network without
an account. Sign in with Apple on both Macs to list active hosts across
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

## How the Macs find each other

The directory answers “Which of my Macs recently reported that it was
hosting?” It also passes on a request asking one of those Macs to meet.
The address exchange, called *rendezvous*, answers “Where can these two
paired Macs try to reach each other?” The two services work independently.
Here’s how they fit into the proposed travel scenario.

```text
                     Coordinator
              Directory and addresses
                 /               \
         Host details           Host list
         and address            and address
               /                   \
     Mac Studio  <----------------->  MacBook
      at home    Encrypted channel    away
```

1. **Find the Studio.** While signed in and hosting, the Studio publishes its
   name and device ID while hosting. The MacBook checks for hosts while
   its list is active. Both refresh about every 10 seconds. When hosting
   stops, the Studio asks the directory to remove it. If the Studio loses
   power, the listing expires 30 seconds after its last update. The MacBook
   sees that change on its next successful refresh. A listing alone grants
   no access.
2. **Ask the Studio to meet.** **Connect** tries your local network first.
   If the paired Studio doesn’t respond and it’s online on your account,
   Daylight asks whether to try over the internet. **Cancel** ends the
   attempt. If you agree, the MacBook signs a short wake request with
   the key from your pairing and leaves it with the directory for the
   Studio’s listing. While hosting, the Studio keeps one poll open to the
   directory and receives the request as soon as it arrives. The Studio
   checks the signature against its saved pairing and ignores anything
   else. The directory doesn’t interpret the request. It drops the request
   after 30 seconds, or sooner if the Studio stops hosting.
3. **Exchange addresses.** Each Mac asks the coordinator which IPv4 address
   and UDP port it sees. Each signs its reported address, a timestamp, a
   random session ID and the fingerprint of a fresh connection certificate.
   The coordinator matches the two submissions and returns each Mac’s
   details to the other.
4. **Check the other Mac.** Each Mac verifies its peer’s signature against
   the certificate saved during local pairing. Both send small UDP packets
   directly to each other to test reachability. They then open a QUIC
   connection using TLS 1.3. Each checks that the other presents the
   certificate identified in its signed message. Hosting permissions
   remain on the Studio.

## What “Online” means

**Online** means a Mac has recently reported that it’s hosting. A saved Mac
gets a status beside its existing name. A new one appears under **On your
account**. The first pairing happens with both Macs on the same local network.
Even if two hosts use the same name, Daylight checks the identity it saved
when you paired. Each host keeps its own permissions for control and sharing.

**Allowed Local IP** limits local pairing and local connections. An internet
connection uses the saved pairing and device permissions regardless of the
MacBook’s public IP. You can reconnect after moving from Wi-Fi to a mobile
hotspot without editing the host’s settings. To block a Mac on both routes,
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

In a loopback test the Mac used the directory and the address exchange to
start a direct session and decoded generated 1440p video at about 60 fps.
The host can lower the bitrate as loss and delay rise. Measurements across
real networks are still pending.

## Why connections can fail

Home routers often translate outgoing addresses and ports. Sending packets
from both ends can open a path back through each router, a technique called
UDP hole punching. Some routers choose a different port for each destination.
Some networks block UDP entirely. Either can prevent the Macs from connecting,
even when the Studio appears in the directory.

The current design supports IPv4 and has no relay fallback. That keeps
the coordinator out of the session data path at the cost of reachability
on restrictive networks. An outage can prevent a new match. Local pairing
and local network sessions work independently of the directory.

## What the coordinator can see

- **Directory.** The service knows which sessions share an account,
  the host’s name and device ID, and when the host checks in. Devices on
  that account receive just the names and IDs of current hosts. Only the
  publishing credential can edit a live listing. Another device on that
  account can reuse an expired ID, so the Macs always need their local
  pairing records to establish trust.
- **Wake requests.** The directory holds each request for up to
  30 seconds. It knows which device sent it, to which listing and when.
  Daylight signs the request but doesn’t encrypt it. The coordinator never
  parses it, but a compromised coordinator could read the pair identifier,
  host ID and issue time inside. Only the publishing device can collect a
  listing’s requests, and only the sender can withdraw one. The host
  rejects forged, expired and replayed requests.
- **Address exchange.** The Macs sign their address details. These travel
  in clear text over UDP. The coordinator and network observers can see
  addresses, ports, roles, timing and connection details. An identifier
  derived from the two pairing certificates links repeated attempts by
  the same pair.
- **Control channel.** The Macs retain the private keys. Assuming those
  keys and the devices stay secure, a compromised coordinator could
  misdirect probes or block a connection. It could neither impersonate
  a paired Mac nor read the encrypted control or video packets.

## How the service limits its work

The Rust service issues a short-lived cookie before accepting an address.
Returning it shows that packets can reach that address. The Macs handle
identity verification. Fixed-size 408-byte requests and replies limit
response size. Rate limits and caps on registrations bound the work and
memory spent on connection attempts. Address registrations expire within
30 seconds unless renewed with fresh details.

Wake requests expire after 30 seconds. Each device, each listing and the
whole service has a cap on queued requests. Each listing keeps at most one
poll open, and at most 256 polls wait across the service. A waiting poll
never holds the directory’s lock, so other directory requests aren’t
delayed while it waits.

The optional owner dashboard shows current registrations, matched pairs,
rejected packets, uptime and matched attempts over the last hour and day.
A match means the coordinator received a host and a client registration
for the same pair. The counts cannot tell the owner whether a connection
succeeded, how long it lasted or its bitrate.
The dashboard exposes aggregate counts only. It runs on a separate local port and requires the owner’s credentials. Signing in to Daylight grants access only to your own list of Macs. Restarting the service clears
the listings, wake requests, registrations and history. Account sessions survive a restart when the database volume is retained.

## For operators

The default setup listens only on the local machine. The directory and
owner dashboard are disabled by default and use separate credentials.

- [Configure Sign in with Apple](apple-auth.md)
- [Deploy to Kubernetes](kubernetes.md)
- [Run locally and configure the test directory](../README.md#run-locally)
- [Read the wake request contract and limits](../README.md#wake-requests)
- [Read the UDP protocol and capacity limits](../README.md#udp-rendezvous)
- [Set up the owner dashboard and interpret its counters](dashboard.md)
