# PGPony 4.8.3

A patch release with three fixes. 4.8.3 carries versionCode 483 and installs in place over 4.8.2. No release
candidate came before it; it was tested on a device before the tag.

## Mail apps

A message encrypted to an ML-DSA key, or to a v4 key with an ML-KEM-768 subkey, decrypts when a mail app asks
PGPony for it through the OpenPGP API (#116). PGPony opened these messages itself, but FairEmail, K-9 Mail and
Thunderbird were told none of PGPony's keys could decrypt them: these keys can't be loaded the usual way, and the
API's decrypt only tried keys that can. It now finds the key the message names, asks for its passphrase and opens
it the way the Decrypt tab does.

## Keys from GnuPG 2.5

A secret key exported from GnuPG 2.5 with a Kyber subkey (ky768_cv25519 or ky1024_cv448) imports whole. PGPony
kept the primary and dropped the Kyber subkey and every subkey after it, with no error, so the key showed no
subkeys and could not decrypt. gpg writes that subkey's secret in its own format (gpg-agent's S-expression behind
a GNU S2K, mode 1003), which the import did not read. PGPony now reads it, with or without the seed that gpg
2.5.24 adds. The subkey is unlocked with the key's passphrase when a message needs it, changing or removing the
passphrase covers it, and an export gives gpg the subkey back as gpg wrote it.

## Key Details

The Last checked row keeps its label when a key server check finds the key on none of your servers (#90). The list
of servers pushed the label off the row; it now sits on its own lines under the label.

A LibrePGP v5 key reads "LibrePGP v5" on the Format row, where it read "OpenPGP v4 · RFC 4880". A v5 key with an
Ed448 primary and no ML-KEM subkey is named from the key itself ("Ed448"), where it read "Ed25519+Cv25519".
