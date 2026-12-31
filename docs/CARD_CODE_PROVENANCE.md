# Where the security key code came from

PGPony Android is Apache-2.0. Two well known Android implementations of the OpenPGP card are GPLv3: OpenKeychain's
`securitytoken` package, and Cotech's HWSecurity SDK, which shares code with it. In December 2026 a reader of the source
asked whether PGPony's security key code was derived from HWSecurity, going by class names such as `CommandApdu`.
Code from either project could not be part of PGPony under its licence, so it was checked. This note says what was
compared, how, and what came out.

## What was compared

- PGPony: `crypto/card/` (29 files), `usb/` and `nfc/` (2 files each), at commit aac3dbe (30 December 2026), and
  the same directories in the first public commit, 77afcb6 (19 June 2026, 21 files).
- OpenKeychain at 8d0bd1f8537fb3a795fda8161f730a313ef7b01c: the `securitytoken` package.
- HWSecurity at d69636b10dacc50e9091e14c90cac5e13c764e8a: all of its modules.

## How

1. Shared runs of code. Comments, imports and language keywords were removed, and every run of six consecutive
   identifiers and numbers in PGPony's files was looked up in both projects. Copied code keeps such runs even after
   some renaming.
2. A read of the code side by side, class by class: command and response APDU, BER-TLV, the CCID framing and exchange,
   the CCID descriptor, the USB and NFC transports, command chaining and GET RESPONSE, the KDF data object, key
   import, algorithm attributes, PSO:DECIPHER with the RFC 6637 key derivation, and PSO:CDS. This looks for what the
   first step can't see, a translation with everything renamed.

## Result

No code from either project was found.

Of the 11,462 runs in PGPony's files, 4 also occur in the other two projects. Two are the object identifier of NIST
P-256, written out. Two are Android's own call for its USB service (`getSystemService(Context.USB_SERVICE) as
UsbManager`). In the first public commit there are none. For comparison, OpenKeychain's and HWSecurity's own
`CommandApdu` classes, which do share an origin, have 363 of 424 runs in common, and their `CcidTransceiver`
classes 462 of 622.

Side by side, the same standards are implemented differently:

| Part | OpenKeychain and HWSecurity | PGPony |
|---|---|---|
| Command APDU | `Ne`, factory methods, a parser, one method for short and extended forms | `Le`, a data class, no parser, extended form in its own method |
| BER-TLV | cursor over a buffer, two-octet tags at most, a composite subclass | index over an array, tags and lengths of any size within bounds, a fixed set of constructed tags |
| CCID | one class holds the USB connection, tries voltages, speaks T=0 and T=1 | framing and exchange are separate from USB and testable without it, whole-APDU readers only, slot status and chained responses |
| Command chaining | a list of 254-octet APDUs built first, extended APDUs when the card has them | 255-octet blocks sent in a loop, always short APDUs, a wrong `Le` retried once |
| Key import | byte streams and the CRT values Java's key holds | a parts list, with the CRT values computed from p, q and d |
| KDF data object | quotient and remainder over the iteration count | a loop over the octets left |
| PINs | cached validation state per connection | sent again for every operation |

What the two sides do share comes from the specifications they implement, or from Android: instruction bytes, tags
and status words from the OpenPGP card specification and ISO 7816-4, message types and offsets from the USB CCID
specification, and names those documents use (command APDU, response APDU, CCID, KDF). `javax.smartcardio` has a
`CommandAPDU` too. Both sides name a TLV lookup `findRecursive`; the bodies differ.

## Limits

This is a comparison of source, not a legal opinion. It covers these two projects at the commits above. The first step
can be repeated on later versions; it takes a clone of each repository and a few lines of script.

## Hardware identifiers

The same discussion raised card code that leaks the hardware's identity. `CardHardwareIdTest` signs, encrypts and
decrypts on a card in software with a known serial number, and checks that neither the serial nor the card's
application ID is in the signatures, the encrypted messages, the content inside them, the decrypt results or the error
texts. It also checks that the security key code writes no log.

Two things are as intended:

- A signature names the OpenPGP key that made it (its Issuer Fingerprint), as one made on the phone does. The card
  stores a copy of that fingerprint, but it identifies the key, not the card.
- A private key export after Move to Security Key contains the card's application ID, serial number included. That is
  gpg's format for a key whose secret is on a card, and gpg uses it to say which card to insert. The export goes
  through the same checks as any private key export. A public key never contains it.
