# CustHub on iPhone

This app runs one independent node while it is in the foreground. It uses the
same C network, signed membership list, grants and file service as a computer.
The app opens no control port and offers no shell, port forwarding, package
distribution or relay service.

## Build

Use a Mac with Xcode and an installed iOS simulator. Run these commands from
the `src/mesh` directory. The build uses Xcode's command-line tools and links only
Apple frameworks and the existing CustHub sources.

```sh
OUTDIR=/tmp/custhub-sim ios/build.sh
xcrun simctl install booted /tmp/custhub-sim/CustHub.app
xcrun simctl launch booted com.custhub.node
OUTDIR=/tmp/custhub-device ios/build.sh iphoneos
```

The iPhone build is unsigned. Installing on a physical device requires a
matching bundle identifier, provisioning profile and code signature.
The build currently targets iOS 16 or later.

## Join

1. Get a trusted `custhub3.seed` from the network administrator. It must include
   the network's master **public** key, signed member list and an entry address.
   Verify the source before opening it. The first seed establishes trust.
2. Open the app and choose **Import enrollment file**. Keep the app open.
   Share the displayed join code with the administrator, who approves it with
   `custhub key approve CODE phone`.
3. Turn on only the operations you want to share. Have the administrator issue
   a fresh grant **after** enabling them. The device key lives in the private,
   protected app container and is excluded from backups.

## Use the phone from a computer

The following examples assume you hold the unlocked master key. Supply
`--for` to issue a pass for another caller. Use the grant ID printed by each
command for its matching operation. Use a new task ID for each new upload.

```sh
custhub key pass --to phone --path inbox --grant rw
custhub send note.txt phone note.txt --grant FILE_ID
custhub files phone FILE_ID --json
custhub pull received.txt phone note.txt --grant FILE_ID
custhub key pass --to phone --svc status --grant read
custhub device phone STATUS_ID
custhub key pass --to phone --svc compute --grant hash
custhub hash phone HASH_ID note.txt
custhub key pass --to phone --svc photos --grant write
custhub send image.jpg phone . --grant ADD_ID
custhub key pass --to phone --svc photos --grant read
custhub pull copy.jpg phone selected.jpg --grant PHOTO_ID
```

- The `inbox` resource is **Files → On My iPhone → CustHub → Transfers**.
  File reading and writing are separate switches. Hashing requires reading
  and returns the BLAKE2b-256 digest of a single named file.
- Battery level is `null` when unavailable. Storage is reported in bytes.
- Photo reading shares a copy of exactly one image chosen in the system
  picker. Export preserves its bytes. Choose a matching filename extension.
  Adding images requests add-only access to Photos. It does not permit browsing.
- Backgrounding pauses work. Returning to the app reconnects. Turning off
  sharing stops access. Re-enabling a switch or restarting the app requires
  fresh grants. Local consent is session-only.
- If an interrupted photo import has no definitive result, check Photos
  before starting a new task. An uncertain import is not repeated automatically.

## Test

Run `ios/host-test.sh` on a POSIX host. The isolated loopback test checks
signed enrollment and service discovery, file transfer, status, hashing,
suspension, reconnection and revocation. A simulated photo library counts
imports. The test disconnects a caller before its receipt, retries the upload
and checks recovery from pending and completed records. UIKit and PhotoKit
require a simulator or device.

On a simulator or device, also verify the approval code, grant acquisition,
file round trip, background pause, reactivation and local switch withdrawal.
For Photos, repeat a completed upload with the same task ID, verify one image
in the library, and confirm the recipient can pull only the selected copy.
