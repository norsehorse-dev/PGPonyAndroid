# PGPony 4.8.6

A patch release for two decrypt bugs that involve a security key, with subkey management for keys whose primary is
on a security key, contributed in #146. 4.8.6 carries versionCode 486 and installs in place over 4.8.5.

## Decrypt

A message encrypted to a security key and to a key pair on the phone opens with the key on the phone. Up to 4.8.5
the Decrypt tab looked for a paired security key among the recipients first, asked for its PIN and a tap, and took
the "Decrypt with" picker away, so the key on the phone could not be chosen at all. PGPony now looks for both. When
the phone holds a key for the message, that key is selected and nothing is asked of the security key. The security
key is still in the picker: choosing it switches to the PIN and tap, and the picker stays so the choice can be
changed back. A message to the security key alone behaves as before. The same order applies to files and to a
message shared into PGPony. A key pair imported with its subkeys on a card does not count as held on the phone.

A security key is offered for a message that also has a post-quantum recipient. A message to a key on a security
key and to an ML-KEM key (ML-KEM-768 or ML-KEM-1024) read as having no recipients PGPony could name, so the
security key was never offered, and choosing it by hand failed. This came with Bouncy Castle 1.87 in 4.8.5. The
classical recipients of such a message are now read, in the Decrypt tab, for mail apps, for shared messages and
for Password Store entries, and the security key opens it. When the phone holds the ML-KEM key, that key opens
the message, as above.

## Keys

Subkeys can be managed on a key whose primary is on a security key (#146, an outside contribution). A subkey can
be added to such a key when the phone holds no secret keys for it, each subkey shows whether its secret is on the
card or on the phone, and a subkey held on the phone can be removed.
